; SPDX-License-Identifier: GPL-3.0-or-later
; ---------------------------------------------------------------------------
; C64SSH M0(a) UCI socket feasibility spike - pure ca65 6502 assembly
;
; Proves the C64 Ultimate UCI Network target from assembly:
;   1. detect UCI (identification register $DF1D == $C9)
;   2. OPEN_TCP to UCI_HOST:UCI_PORT (see src/m0_uci_config.inc)
;   3. WRITE_SOCKET the configured HTTP request
;   4. READ_SOCKET in <=512-byte requests until the peer closes or the
;      40x25 text screen is full
;   5. CLOSE_SOCKET
; and displays UCI status lines plus the received text on the 40x25
; full-colour bitmap screen (8x8 font from build/fonts/font8x8_c64.bin).
;
; UCI protocol reference:
;   1541 Ultimate documentation, UCI Core Architecture and Network Target.
; The timing/fence pattern (fence after UCI register writes, wait for the
; STATE bit-5 reply-valid flag, one DATA_ACC pulse after draining both
; queues, wall-clock CIA1 TOD timeouts) is modelled on JC-000/c64-https
; (MIT licence); see THIRD-PARTY-NOTICES.md.
;
; Hardware requirements on a real C64 Ultimate:
;   - Command Interface enabled (UCI at $DF1C-$DF1F)
;   - network connected, Wi-Fi or Ethernet
;   - optional: Turbo Control = C64U Turbo Registers for 64 MHz ($D031 = $8F)
;
; Test harness hook: $0380 is set to $A5 immediately before the final halt
; loop. That address is in the C64 cassette buffer and is ignored on hardware.
; ---------------------------------------------------------------------------

.setcpu "6502"

.include "m0_uci_config.inc"

.macro set_str label
    lda #<label
    sta strp
    lda #>label
    sta strp+1
.endmacro

; --- hardware -----------------------------------------------------------------
VIC_BORDER = $D020
VIC_BG     = $D021
VIC_D011   = $D011
VIC_D015   = $D015
VIC_D016   = $D016
VIC_D018   = $D018
VIC_DD00   = $DD00
CIA_DC00   = $DC00
CIA_DC01   = $DC01
CIA_DC0D   = $DC0D
CIA_DD0D   = $DD0D
CIA_TOD_TENTHS = $DC08
CIA_TOD_SEC    = $DC09
CIA_TOD_MIN    = $DC0A
CIA_TOD_HOUR   = $DC0B
CIA_CRB        = $DC0F
TURBO_REG      = $D031

SCREEN     = $0400
BITMAP     = $2000
TEST_SENTINEL = $0380

; --- UCI registers and bits ---------------------------------------------------
UCI_STATUS      = $DF1C   ; read
UCI_CONTROL     = $DF1C   ; write
UCI_CMD_DATA    = $DF1D   ; write command queue
UCI_ID          = $DF1D   ; read identification ($C9 when UCI is on)
UCI_RESP_DATA   = $DF1E   ; read response data queue
UCI_STATUS_DATA = $DF1F   ; read status queue

UCI_ID_VALUE      = $C9
UCI_STAT_DATA_AV  = $80
UCI_STAT_STAT_AV  = $40
UCI_STAT_STATE    = $30
UCI_STAT_REPLY_VALID = $20
UCI_STAT_ERROR    = $08
UCI_STAT_ABORT_PENDING = $04
UCI_STAT_CMD_BUSY = $01
UCI_CTRL_PUSH_CMD = $01
UCI_CTRL_DATA_ACC = $02
UCI_CTRL_ABORT    = $04
UCI_CTRL_CLR_ERR  = $08

UCI_TARGET_NETWORK   = $03
UCI_CMD_TCP_CONNECT  = $07
UCI_CMD_SOCKET_CLOSE = $09
UCI_CMD_SOCKET_READ  = $10
UCI_CMD_SOCKET_WRITE = $11

UCI_READ_CHUNK   = 512    ; max bytes requested per READ_SOCKET
UCI_TIMEOUT_TENTHS = 250  ; 25 seconds wall clock (OPEN_TCP DNS can take ~18s)
UCI_READ_MAX     = 8      ; stop after this many read transactions

; --- zero page ----------------------------------------------------------------
.segment "ZEROPAGE"
strp:       .res 2
scrptr:     .res 2
glyphp:     .res 2
bmp:        .res 2
scrp:       .res 2
resp_ptr:   .res 2
resp_max:   .res 2
resp_count: .res 2
resp_len:   .res 2
numv:       .res 2
tmp16:      .res 2
total_bytes:.res 2
cur_row:    .res 1
cur_col:    .res 1
row:        .res 1
col:        .res 1
tmpa:       .res 1
tmpb:       .res 1
tmpc:       .res 1
char_tmp:   .res 1
status_len: .res 1
sock_handle:.res 1
read_count: .res 1
closed_flag:.res 1
tol_last:   .res 1
tol_elapsed:.res 1

; --- BSS buffers in free RAM ($4000-$4FFF) ------------------------------------
.segment "BSS"
screenbuf:  .res 1000     ; 40x25 characters
resp_buf:   .res 544      ; response data (2-byte header + up to 512 bytes + slack)
status_buf: .res 64       ; NUL-terminated UCI status line

; --- load address word --------------------------------------------------------
.segment "LOADADDR"
    .word $0801

; --- code ---------------------------------------------------------------------
.segment "CODE"
basic_stub:
    ; 10 SYS 2061  ($0801..$080C, execution begins at $080D)
    .byte $0B, $08, $0A, $00, $9E, $32, $30, $36, $31, $00, $00, $00

start:
    sei
    cld
    ldx #$FF
    txs

    ; silence CIA IRQs; TOD below is used only as a wall-clock time source
    lda #$7F
    sta CIA_DC0D
    sta CIA_DD0D
    lda CIA_DC0D
    lda CIA_DD0D

    ; start CIA1 Time-of-Day clock (10 Hz tenths tick regardless of turbo)
    lda CIA_CRB
    and #$7F              ; writes target the clock, not the alarm
    sta CIA_CRB
    lda #0
    sta CIA_TOD_HOUR      ; writing HOURS halts the clock
    sta CIA_TOD_MIN
    sta CIA_TOD_SEC
    sta CIA_TOD_TENTHS    ; writing TENTHS starts it

    ; C64U turbo request: 64 MHz + badline/sprite CPU stall disable
    lda #$8F
    sta TURBO_REG

    ; VIC: bank 0, hires bitmap at $2000, screen matrix at $0400
    lda VIC_DD00
    and #$FC
    ora #$03
    sta VIC_DD00
    lda #$0B              ; display off while initialising
    sta VIC_D011
    lda #$08
    sta VIC_D016
    lda #$18
    sta VIC_D018
    lda #0
    sta VIC_D015
    sta VIC_BORDER
    sta VIC_BG

    jsr clear_screenbuf
    lda #0
    jsr set_row
    set_str msg_header
    jsr put_cstr
    jsr next_line

    ; --- 1. UCI detection ---
    lda UCI_ID
    sta tmpa
    cmp #UCI_ID_VALUE
    beq @uci_present

    set_str msg_no_uci
    jsr put_cstr
    lda tmpa
    jsr put_hex8
    jsr next_line
    set_str msg_no_uci_2
    jsr put_cstr
    jsr next_line
    set_str msg_no_uci_3
    jsr put_cstr
    jsr next_line
    set_str msg_no_uci_4
    jsr put_cstr
    jsr next_line
    set_str msg_no_uci_5
    jsr put_cstr
    jsr next_line
    jsr render_text
    jmp finish_done

@uci_present:
    set_str msg_uci_ok
    jsr put_cstr
    lda tmpa
    jsr put_hex8
    jsr next_line
    set_str msg_host
    jsr put_cstr
    set_str host_str
    jsr put_cstr
    lda #':'
    jsr put_char
    lda #<UCI_PORT
    sta numv
    lda #>UCI_PORT
    sta numv+1
    jsr put_dec16
    jsr next_line

    ; flush any stale UCI state before the first command
    lda #UCI_CTRL_ABORT
    sta UCI_CONTROL
    jsr uci_settle
    jsr uci_wait_idle
    bcs @uci_init_timeout

    ; --- 2. OPEN_TCP ---
    lda #3
    jsr set_row
    set_str msg_opening
    jsr put_cstr
    jsr render_text
    jsr cmd_open_tcp
    bcs @open_timeout
    jsr status_is_ok
    bne @open_bad_status
    lda resp_count
    beq @open_bad_status
    lda resp_buf
    sta sock_handle
    lda #3
    jsr set_row
    set_str msg_open_ok
    jsr put_cstr
    lda sock_handle
    jsr put_dec8
    jsr next_line            ; row 4
    jmp @do_write

@uci_init_timeout:
    set_str msg_uci_timeout
    jsr put_cstr
    jsr next_line
    jsr render_text
    jmp finish_done

@open_timeout:
    lda #3
    jsr set_row
    set_str msg_open_to
    jsr put_cstr
    jsr render_text
    jmp finish_done

@open_bad_status:
    lda #3
    jsr set_row
    set_str msg_open_err
    jsr put_cstr
    set_str status_buf
    jsr put_cstr
    jsr render_text
    jmp finish_done

    ; --- 3. WRITE_SOCKET ---
@do_write:
    set_str msg_write_pre
    jsr put_cstr
    jsr render_text
    jsr cmd_write_socket
    bcs @write_timeout
    jsr status_is_ok
    bne @write_bad_status

    lda #4
    jsr set_row
    set_str msg_write_ok
    jsr put_cstr
    lda resp_buf
    sta numv
    lda resp_buf+1
    sta numv+1
    jsr put_dec16
    lda #'/'
    jsr put_char
    lda #<request_len
    sta numv
    lda #>request_len
    sta numv+1
    jsr put_dec16

    ; separator at row 6; response text starts at row 7
    lda #6
    jsr set_row
    set_str msg_sep
    jsr put_cstr
    jsr next_line
    jmp @do_reads

@write_timeout:
    lda #4
    jsr set_row
    set_str msg_write_to
    jsr put_cstr
    jsr render_text
    jmp finish_done

@write_bad_status:
    lda #4
    jsr set_row
    set_str msg_write_err
    jsr put_cstr
    set_str status_buf
    jsr put_cstr
    jsr render_text
    jmp finish_done

    ; --- 4. READ_SOCKET loop ---
@do_reads:
    lda #0
    sta read_count
    sta total_bytes
    sta total_bytes+1
    sta closed_flag
@read_loop:
    lda read_count
    cmp #UCI_READ_MAX
    bcs @read_summary
    lda cur_row
    cmp #25
    bcs @read_summary
    jsr cmd_read_socket
    bcs @read_timeout
    jsr status_is_closed
    beq @read_closed
    jsr status_is_ok
    bne @read_bad_status

    ; payload length = LE16 at resp_buf[0..1], clamped to bytes actually read
    lda resp_buf
    sta resp_len
    lda resp_buf+1
    sta resp_len+1
    jsr clamp_resp_len

    clc
    lda total_bytes
    adc resp_len
    sta total_bytes
    lda total_bytes+1
    adc resp_len+1
    sta total_bytes+1

    inc read_count
    jsr print_payload
    jsr render_text
    lda resp_len
    ora resp_len+1
    beq @read_summary
    jmp @read_loop

@read_closed:
    lda #1
    sta closed_flag
    jmp @read_summary

@read_timeout:
    lda #6
    jsr set_row
    set_str msg_read_to
    jsr put_cstr
    jmp @read_summary

@read_bad_status:
    lda #6
    jsr set_row
    set_str msg_read_err
    jsr put_cstr
    set_str status_buf
    jsr put_cstr
    jmp @read_summary

    ; --- 5. CLOSE_SOCKET + summary ---
@read_summary:
    jsr cmd_close_socket
    bcs @close_timeout
    jsr status_is_ok
    bne @close_bad_status
    lda #6
    jsr set_row
    set_str msg_done
    jsr put_cstr
    jmp @write_summary

@close_timeout:
    lda #6
    jsr set_row
    set_str msg_close_to
    jsr put_cstr
    jmp @write_summary

@close_bad_status:
    lda #6
    jsr set_row
    set_str msg_close_err
    jsr put_cstr
    set_str status_buf
    jsr put_cstr

@write_summary:
    lda #5
    jsr set_row
    set_str msg_reads
    jsr put_cstr
    lda read_count
    jsr put_dec8
    set_str msg_bytes
    jsr put_cstr
    lda total_bytes
    sta numv
    lda total_bytes+1
    sta numv+1
    jsr put_dec16
    lda closed_flag
    beq @no_eof
    set_str msg_closed
    jsr put_cstr
@no_eof:
    jsr render_text
    ; fall through to finish_done

finish_done:
    lda #$A5
    sta TEST_SENTINEL
@halt:
    jmp @halt

; ===========================================================================
; Text screen buffer helpers (40x25 characters at screenbuf)
; ===========================================================================

clear_screenbuf:
    lda #<screenbuf
    sta scrptr
    lda #>screenbuf
    sta scrptr+1
    ldy #0
    lda #' '
    ldx #3
@page:
    sta (scrptr),y
    iny
    bne @page
    inc scrptr+1
    dex
    bne @page
    ldy #0
    ldx #232               ; 3*256 + 232 = 1000
@tail:
    sta (scrptr),y
    iny
    dex
    bne @tail
    rts

; set_row: A = row (0..25); sets cur_row, cur_col=0 and scrptr = screenbuf+row*40
set_row:
    sta cur_row
    lda #0
    sta cur_col
    lda #<screenbuf
    sta scrptr
    lda #>screenbuf
    sta scrptr+1
    ldx cur_row
    beq @done
@loop:
    lda scrptr
    clc
    adc #40
    sta scrptr
    bcc @nc
    inc scrptr+1
@nc:
    dex
    bne @loop
@done:
    rts

next_line:
    lda cur_row
    cmp #25
    bcs @done
    inc cur_row
    lda cur_row
    jsr set_row
@done:
    rts

; put_char: A = character; preserves A, X, Y; writes at current position and
; wraps at column 40; ignores writes once cur_row >= 25.
put_char:
    sta char_tmp
    txa
    pha
    tya
    pha
    lda cur_row
    cmp #25
    bcs @done
    ldy #0
    lda char_tmp
    sta (scrptr),y
    inc scrptr
    bne @nowrap
    inc scrptr+1
@nowrap:
    inc cur_col
    lda cur_col
    cmp #40
    bne @done
    lda #0
    sta cur_col
    inc cur_row
@done:
    pla
    tay
    pla
    tax
    lda char_tmp
    rts

; put_cstr: strp -> NUL-terminated string; advances strp to the NUL
put_cstr:
    ldy #0
@loop:
    lda (strp),y
    beq @done
    jsr put_char
    inc strp
    bne @loop
    inc strp+1
    jmp @loop
@done:
    rts

; put_dec8: A = unsigned 8-bit value (0..255)
put_dec8:
    sta tmpa
    ldy #0                 ; leading digit printed?
    ldx #0
@hundreds:
    lda tmpa
    cmp #100
    bcc @hundreds_done
    sec
    sbc #100
    sta tmpa
    inx
    bne @hundreds
@hundreds_done:
    txa
    beq @no_hundreds
    clc
    adc #'0'
    jsr put_char
    ldy #1
@no_hundreds:
    ldx #0
@tens:
    lda tmpa
    cmp #10
    bcc @tens_done
    sec
    sbc #10
    sta tmpa
    inx
    bne @tens
@tens_done:
    txa
    bne @print_tens
    cpy #0
    beq @no_tens
@print_tens:
    txa
    clc
    adc #'0'
    jsr put_char
@no_tens:
    lda tmpa
    clc
    adc #'0'
    jsr put_char
    rts

; put_dec16: numv (LE16) -> decimal
put_dec16:
    lda numv
    sta tmp16
    lda numv+1
    sta tmp16+1
    ldy #0                 ; leading digit printed?
    ldx #0                 ; power table index 0..4
@digit:
    lda #0
    sta tmpc
@sub_loop:
    lda tmp16
    cmp pow_lo,x
    lda tmp16+1
    sbc pow_hi,x
    bcc @sub_done
    lda tmp16
    sec
    sbc pow_lo,x
    sta tmp16
    lda tmp16+1
    sbc pow_hi,x
    sta tmp16+1
    inc tmpc
    jmp @sub_loop
@sub_done:
    lda tmpc
    bne @print_digit
    cpy #0
    beq @next_digit
@print_digit:
    lda tmpc
    clc
    adc #'0'
    jsr put_char
    ldy #1
@next_digit:
    inx
    cpx #5
    bne @digit
    cpy #0
    bne @done
    lda #'0'
    jsr put_char
@done:
    rts

; put_hex8: A = byte -> two uppercase hex digits
put_hex8:
    sta tmpa
    lsr a
    lsr a
    lsr a
    lsr a
    jsr put_hex_nib
    lda tmpa
    and #$0F
put_hex_nib:
    cmp #10
    bcc @digit
    clc
    adc #$37               ; 10 -> 'A' (10 + 55 = 65)
    jmp put_char
@digit:
    clc
    adc #'0'
    jmp put_char

; ===========================================================================
; render_text: draw screenbuf onto the 40x25 full-colour bitmap
;   row 0: $F6 (light gray on blue) header bar
;   rows 1-24: $10 (white on black)
; Uses the 8x8 C64 font at font8x8.
; ===========================================================================
render_text:
    lda #$0B
    sta VIC_D011
    lda #<screenbuf
    sta strp
    lda #>screenbuf
    sta strp+1
    lda #<BITMAP
    sta bmp
    lda #>BITMAP
    sta bmp+1
    lda #<SCREEN
    sta scrp
    lda #>SCREEN
    sta scrp+1
    lda #0
    sta row
@rowloop:
    lda #$10
    ldx row
    bne @have_color
    lda #$F6
@have_color:
    sta tmpc
    lda #0
    sta col
@colloop:
    ldy #0
    lda (strp),y           ; glyph index
    sta tmpa
    inc strp
    bne @no_inc
    inc strp+1
@no_inc:
    ; glyphp = font8x8 + glyph*8
    lda #0
    sta glyphp+1
    lda tmpa
    asl a
    rol glyphp+1
    asl a
    rol glyphp+1
    asl a
    rol glyphp+1
    sta glyphp
    lda glyphp
    clc
    adc #<font8x8
    sta glyphp
    lda glyphp+1
    adc #>font8x8
    sta glyphp+1

    ; screen colour
    ldy #0
    lda tmpc
    sta (scrp),y
    inc scrp
    bne @no_inc2
    inc scrp+1
@no_inc2:
    ; copy 8 glyph bytes
    ldy #0
@copy:
    lda (glyphp),y
    sta (bmp),y
    iny
    cpy #8
    bne @copy
    lda bmp
    clc
    adc #8
    sta bmp
    bcc @no_inc3
    inc bmp+1
@no_inc3:
    inc col
    lda col
    cmp #40
    beq @next_row
    jmp @colloop
@next_row:
    inc row
    lda row
    cmp #25
    beq @done
    jmp @rowloop
@done:
    lda #$3B
    sta VIC_D011
    rts

; ===========================================================================
; UCI transport primitives (register API, $DF1C-$DF1F)
; ===========================================================================

; uci_settle: delay after a UCI register write/settle (~5455 cycles: ~85 us
; at 64 MHz, ~5.5 ms at 1 MHz). Preserves A, X, Y.
uci_settle:
    pha
    txa
    pha
    tya
    pha
    ldx #5
@outer:
    ldy #217
@inner:
    dey
    bne @inner
    dex
    bne @outer
    pla
    tay
    pla
    tax
    pla
    rts

; uci_begin_cmd: A = target id; starts a command by writing $DF1D
uci_begin_cmd:
    sta UCI_CMD_DATA
    jsr uci_settle
    rts

; uci_put_byte: A = command/parameter byte
uci_put_byte:
    sta UCI_CMD_DATA
    jsr uci_settle
    rts

; uci_wait_idle: wait until STATE==0, CMD_BUSY==0, ABORT_PENDING==0.
; Out: C=0 idle, C=1 25-second timeout.
uci_wait_idle:
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    sta tol_last
    lda #0
    sta tol_elapsed
@loop:
    lda UCI_STATUS
    and #(UCI_STAT_STATE | UCI_STAT_ABORT_PENDING | UCI_STAT_CMD_BUSY)
    beq @idle
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    cmp tol_last
    beq @again
    sta tol_last
    inc tol_elapsed
    lda tol_elapsed
    cmp #UCI_TIMEOUT_TENTHS
    bcc @again
    sec
    rts
@again:
    jmp @loop
@idle:
    clc
    rts

; uci_push_wait: clear ERROR, push the command, wait for reply staged
; (STATE bit 5, $20) or push rejected (ERROR, $08). C=0 reply/error ready,
; C=1 timeout.
uci_push_wait:
    lda #UCI_CTRL_CLR_ERR
    sta UCI_CONTROL
    jsr uci_settle
    lda #UCI_CTRL_PUSH_CMD
    sta UCI_CONTROL
    jsr uci_settle
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    sta tol_last
    lda #0
    sta tol_elapsed
@loop:
    lda UCI_STATUS
    and #(UCI_STAT_REPLY_VALID | UCI_STAT_ERROR)
    bne @ready
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    cmp tol_last
    beq @again
    sta tol_last
    inc tol_elapsed
    lda tol_elapsed
    cmp #UCI_TIMEOUT_TENTHS
    bcc @again
    sec
    rts
@again:
    jmp @loop
@ready:
    clc
    rts

; uci_check_err: C=1 if the status ERROR bit was set (and clear it)
uci_check_err:
    lda UCI_STATUS
    and #UCI_STAT_ERROR
    bne @has_err
    clc
    rts
@has_err:
    lda #UCI_CTRL_CLR_ERR
    sta UCI_CONTROL
    jsr uci_settle
    sec
    rts

; uci_read_resp: read DATA_AV bytes into resp_ptr up to resp_max (LE16),
; setting resp_count (LE16). Reads auto-advance the UCI response FIFO.
uci_read_resp:
    lda #0
    sta resp_count
    sta resp_count+1
@loop:
    lda resp_count
    cmp resp_max
    lda resp_count+1
    sbc resp_max+1
    bcs @done
    lda UCI_STATUS
    and #UCI_STAT_DATA_AV
    beq @done
    lda UCI_RESP_DATA
    ldy #0
    sta (resp_ptr),y
    inc resp_ptr
    bne @no_inc
    inc resp_ptr+1
@no_inc:
    inc resp_count
    bne @loop
    inc resp_count+1
    jmp @loop
@done:
    rts

; uci_drain_resp: discard any remaining response data bytes
uci_drain_resp:
    lda UCI_STATUS
    and #UCI_STAT_DATA_AV
    beq @done
    lda UCI_RESP_DATA
    jmp uci_drain_resp
@done:
    rts

; uci_drain_status: drain the status queue into status_buf (max 63 bytes),
; NUL-terminated; status_len = stored length.
uci_drain_status:
    lda #0
    sta status_len
    ldy #0
@loop:
    lda UCI_STATUS
    and #UCI_STAT_STAT_AV
    beq @done
    lda UCI_STATUS_DATA
    cpy #63
    bcs @skip_store
    sta status_buf,y
    iny
@skip_store:
    jmp @loop
@done:
    sty status_len
    lda #0
    sta status_buf,y
    rts

; uci_ack: one DATA_ACC pulse ends the transaction and resets both queues
uci_ack:
    lda #UCI_CTRL_DATA_ACC
    sta UCI_CONTROL
    jsr uci_settle
    rts

; status_is_ok: Z=1 if status line starts with "00"
status_is_ok:
    lda status_len
    cmp #2
    bcc @no
    lda status_buf
    cmp #'0'
    bne @no
    lda status_buf+1
    cmp #'0'
    rts
@no:
    lda #1
    rts

; status_is_closed: Z=1 if status line starts with "01"
status_is_closed:
    lda status_len
    cmp #2
    bcc @no
    lda status_buf
    cmp #'0'
    bne @no
    lda status_buf+1
    cmp #'1'
    rts
@no:
    lda #1
    rts

; finish_cmd: push the command just built, read response data into resp_buf
; (max 514), drain leftovers, capture the status line, pulse DATA_ACC.
; C=0 transaction complete (check status_buf); C=1 timeout / push rejected.
finish_cmd:
    jsr uci_push_wait
    bcs @timeout
    jsr uci_check_err
    bcs @busy
    lda #<resp_buf
    sta resp_ptr
    lda #>resp_buf
    sta resp_ptr+1
    lda #<514
    sta resp_max
    lda #>514
    sta resp_max+1
    jsr uci_read_resp
    jsr uci_drain_resp
    jsr uci_drain_status
    jsr uci_ack
    clc
    rts
@timeout:
    lda #0
    sta status_len
    sta status_buf
    sec
    rts
@busy:
    jsr uci_drain_resp
    jsr uci_drain_status
    jsr uci_ack
    lda #0
    sta status_len
    sta status_buf
    sec
    rts

; ===========================================================================
; Network commands
; ===========================================================================

; cmd_open_tcp: $03 $07 <port_lo> <port_hi> <host bytes> $00
cmd_open_tcp:
    lda #UCI_TARGET_NETWORK
    jsr uci_begin_cmd
    lda #UCI_CMD_TCP_CONNECT
    jsr uci_put_byte
    lda #<UCI_PORT
    jsr uci_put_byte
    lda #>UCI_PORT
    jsr uci_put_byte
    lda #<host_str
    sta strp
    lda #>host_str
    sta strp+1
@hostloop:
    ldy #0
    lda (strp),y
    jsr uci_put_byte
    cmp #0
    beq @hostdone
    inc strp
    bne @hostloop
    inc strp+1
    jmp @hostloop
@hostdone:
    jmp finish_cmd

; cmd_write_socket: $03 $11 <handle> <request bytes>
cmd_write_socket:
    lda #UCI_TARGET_NETWORK
    jsr uci_begin_cmd
    lda #UCI_CMD_SOCKET_WRITE
    jsr uci_put_byte
    lda sock_handle
    jsr uci_put_byte
    lda #<request_str
    sta strp
    lda #>request_str
    sta strp+1
    lda #<request_len
    sta tmp16
    lda #>request_len
    sta tmp16+1
@loop:
    lda tmp16
    ora tmp16+1
    beq @done
    ldy #0
    lda (strp),y
    jsr uci_put_byte
    inc strp
    bne @no_inc
    inc strp+1
@no_inc:
    lda tmp16
    bne @dec_lo
    dec tmp16+1
@dec_lo:
    dec tmp16
    jmp @loop
@done:
    jmp finish_cmd

; cmd_read_socket: $03 $10 <handle> <len_lo> <len_hi> with len = 512 ($0200)
cmd_read_socket:
    lda #UCI_TARGET_NETWORK
    jsr uci_begin_cmd
    lda #UCI_CMD_SOCKET_READ
    jsr uci_put_byte
    lda sock_handle
    jsr uci_put_byte
    lda #<UCI_READ_CHUNK
    jsr uci_put_byte
    lda #>UCI_READ_CHUNK
    jsr uci_put_byte
    jmp finish_cmd

; cmd_close_socket: $03 $09 <handle>
cmd_close_socket:
    lda #UCI_TARGET_NETWORK
    jsr uci_begin_cmd
    lda #UCI_CMD_SOCKET_CLOSE
    jsr uci_put_byte
    lda sock_handle
    jsr uci_put_byte
    jmp finish_cmd

; ===========================================================================
; Response payload handling
; ===========================================================================

; clamp_resp_len: resp_len = min(resp_len, max(resp_count-2, 0), 512)
clamp_resp_len:
    lda resp_count
    sec
    sbc #2
    sta tmp16
    lda resp_count+1
    sbc #0
    sta tmp16+1
    bcs @have_avail
    lda #0
    sta tmp16
    sta tmp16+1
@have_avail:
    lda resp_len
    cmp tmp16
    lda resp_len+1
    sbc tmp16+1
    bcc @cap512
    lda tmp16
    sta resp_len
    lda tmp16+1
    sta resp_len+1
@cap512:
    lda resp_len+1
    cmp #$02
    bcc @done
    bne @cap
    lda resp_len
    beq @done
@cap:
    lda #$00
    sta resp_len
    lda #$02
    sta resp_len+1
@done:
    rts

; print_payload: append resp_buf+2 .. resp_len bytes to the text screen.
; CR is ignored, LF starts a new line, TAB becomes 4 spaces, other control
; bytes become '.', printable ASCII is printed directly. Stops at row 25.
print_payload:
    lda #<(resp_buf+2)
    sta strp
    lda #>(resp_buf+2)
    sta strp+1
    lda resp_len
    sta resp_count
    lda resp_len+1
    sta resp_count+1
@loop:
    lda resp_count
    ora resp_count+1
    beq @done
    lda cur_row
    cmp #25
    bcs @done
    ldy #0
    lda (strp),y
    sta tmpa
    inc strp
    bne @no_inc
    inc strp+1
@no_inc:
    lda resp_count
    bne @dec_lo
    dec resp_count+1
@dec_lo:
    dec resp_count
    lda tmpa
    cmp #13
    beq @loop
    cmp #10
    beq @newline
    cmp #9
    beq @tab
    cmp #32
    bcc @dot
    cmp #127
    bcs @dot
    jsr put_char
    jmp @loop
@newline:
    jsr next_line
    jmp @loop
@tab:
    lda #' '
    jsr put_char
    jsr put_char
    jsr put_char
    jsr put_char
    jmp @loop
@dot:
    lda #'.'
    jsr put_char
    jmp @loop
@done:
    rts

; ===========================================================================
; Read-only data: UCI timeout / messages / configured host and request
; ===========================================================================
.segment "RODATA"

pow_lo: .byte <10000, <1000, <100, <10, <1
pow_hi: .byte >10000, >1000, >100, >10, >1

msg_header:    .byte "C64SSH UCI SOCKET SPIKE - M0(a)", 0
msg_uci_ok:    .byte "UCI: present, ID=$", 0
msg_no_uci:    .byte "UCI NOT DETECTED, ID=$", 0
msg_no_uci_2:  .byte "Enable Command Interface in C64U menu:", 0
msg_no_uci_3:  .byte "  C64/Cartridge Settings ->", 0
msg_no_uci_4:  .byte "  Command Interface = Enabled", 0
msg_no_uci_5:  .byte "Then reset and run this PRG again.", 0
msg_uci_timeout: .byte "UCI init: TIMEOUT waiting for idle", 0
msg_host:      .byte "HOST: ", 0
msg_opening:   .byte "OPEN_TCP: connecting...", 0
msg_open_ok:   .byte "OPEN_TCP: 00,OK handle=", 0
msg_open_to:   .byte "OPEN_TCP: TIMEOUT", 0
msg_open_err:  .byte "OPEN_TCP status: ", 0
msg_write_pre: .byte "WRITE_SOCKET: sending...", 0
msg_write_ok:  .byte "WRITE_SOCKET: 00,OK sent ", 0
msg_write_to:  .byte "WRITE_SOCKET: TIMEOUT", 0
msg_write_err: .byte "WRITE_SOCKET status: ", 0
msg_sep:       .byte "---- RESPONSE ----", 0
msg_reads:     .byte "READS: ", 0
msg_bytes:     .byte "  BYTES: ", 0
msg_closed:    .byte "  EOF", 0
msg_read_to:   .byte "READ_SOCKET: TIMEOUT", 0
msg_read_err:  .byte "READ_SOCKET status: ", 0
msg_done:      .byte "CLOSE: 00,OK  SPIKE DONE - RESET C64", 0
msg_close_to:  .byte "CLOSE_SOCKET: TIMEOUT", 0
msg_close_err: .byte "CLOSE_SOCKET status: ", 0

host_str:
    .byte UCI_HOST, 0

request_str:
    .byte "GET ", UCI_REQUEST_PATH, " HTTP/1.0", $0D, $0A
    .byte "Host: ", UCI_HOST, $0D, $0A
    .byte $0D, $0A
request_end:
request_len = request_end - request_str

; ---------------------------------------------------------------------------
; 8x8 font (256 glyphs x 8 bytes)
; ---------------------------------------------------------------------------
.segment "FONT8"
font8x8:
    .incbin "font8x8_c64.bin"
