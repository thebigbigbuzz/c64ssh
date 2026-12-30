; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; keyboard.s - C64 keyboard matrix scanner for the C64SSH client
;
; Direct CIA1 scan (all 8 columns), edge detection, 10 Hz auto-repeat via
; CIA1 TOD tenths, and a 64-entry unshifted/shifted key map into ANSI/VT
; bytes and xterm escape sequences.
;
; Matrix index = column*8 + bit  ($DC00 = ~(1<<column), $DC01 bit = row):
;   col0 DEL RETURN RIGHT F7  F1  F3  F5  DOWN
;   col1 3   w      a     4   z   s   e   LSHIFT
;   col2 5   r      d     6   c   f   t   x
;   col3 7   y      g     8   b   h   u   v
;   col4 9   i      j     0   m   k   o   n
;   col5 +   p      l     -   .   :   @   ,
;   col6 £   *      ;     HOME RSHIFT =  ↑   /
;   col7 1   ←      CTRL  2   SPACE  C= q   RUN/STOP
;
; £ = backslash/pipe, ↑ = ^/~, ← = `/~, Shift+Home = clear screen,
; C= or CTRL = control (letter -> &0x1F), C=+RUN/STOP = disconnect.
; Shift+INST/DEL = Insert, Shift+CRSR = reverse direction.
;
; Public interface:
;   kbd_init          reset state (call once at boot)
;   kbd_scan          scan matrix, queue newly pressed / repeated bytes
;   kbd_get           pop one byte: C=1 and A=byte, or C=0 if empty
;   kbd_wait_ascii    block until a printable ASCII byte (for menus/TOFU);
;                     C=1 + A=byte, or C=0 on disconnect request
;   kbd_disc          set to 1 when C=+RUN/STOP is pressed
; ===========================================================================

.import kbd_cur, kbd_prev, kbd_repeat_idx, kbd_repeat_ticks, kbd_hold_idx
.import kbd_last_tod, kbd_ctrl, kbd_shift, kbd_q, kbd_qlen
.importzp cz_a, cz_b, cz_c, cz_d, cz_p0, cz_cur
.importzp sb_key

.export kbd_init, kbd_scan, kbd_get, kbd_wait_ascii, kbd_disc

CIA_DC00      = $DC00
CIA_DC01      = $DC01
CIA_TOD_TENTHS= $DC08
CIA_TOD_HOUR  = $DC0B

K_UP    = $80
K_DOWN  = $81
K_RIGHT = $82
K_LEFT  = $83
K_HOME  = $84
K_DEL   = $85
K_F1    = $86
K_F2    = $87
K_F3    = $88
K_F4    = $89
K_F5    = $8A
K_F6    = $8B
K_F7    = $8C
K_F8    = $8D
K_ESC   = $8E
K_INS   = $8F
K_DISC  = $90
K_CLS   = $91
K_SBUP  = $92         ; C= + SHIFT + CRSR: scrollback page back
K_SBDN  = $93         ; C= + CRSR: scrollback page forward / exit view

.segment "BSS_APP"
kbd_disc: .res 1
kbd_n:    .res 1

.segment "CODE"

; ---------------------------------------------------------------------------
; kbd_init
; ---------------------------------------------------------------------------
kbd_init:
    lda #$FF
    sta kbd_hold_idx
    ; kbd_prev holds the previous *inverted* matrix scan (bit set = pressed),
    ; so it starts at 0: the first key pressed after boot is seen as a new key.
    lda #0
    sta kbd_prev
    sta kbd_prev+1
    sta kbd_prev+2
    sta kbd_prev+3
    sta kbd_prev+4
    sta kbd_prev+5
    sta kbd_prev+6
    sta kbd_prev+7
    sta kbd_disc
    sta kbd_qlen
    sta kbd_repeat_ticks
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    and #$0F
    sta kbd_last_tod
    rts

; ---------------------------------------------------------------------------
; kbd_push_a: append A to kbd_q (drops if full); preserves Y
; ---------------------------------------------------------------------------
kbd_push_a:
    ldx kbd_qlen
    cpx #32
    bcs @full
    sta kbd_q,x
    inc kbd_qlen
@full:
    rts

; kbd_push_cstr: push NUL-terminated string at cz_p0
kbd_push_cstr:
    ldy #0
@l:
    lda (cz_p0),y
    beq @done
    jsr kbd_push_a
    iny
    bne @l
@done:
    rts

; ---------------------------------------------------------------------------
; kbd_code_idx: A = matrix index -> A = mapped code (shifted or not)
; ---------------------------------------------------------------------------
kbd_code_idx:
    tax
    lda kbd_ctrl
    and #$20              ; C= held?
    beq @normal
    cpx #63               ; C= + RUN/STOP = disconnect (index 63 = col7 bit7)
    beq @disc
    cpx #7                ; C= + CRSR (index 7 = col0 bit7) = scrollback
    bne @normal
    lda #K_SBUP           ; SHIFT = page back (older), else page forward
    ldy kbd_shift
    bne @r
    lda #K_SBDN
@r: rts
@disc:
    lda #K_DISC
    rts
@normal:
    lda kbd_shift
    beq @lo
    lda kbd_map_hi,x
    rts
@lo:
    lda kbd_map_lo,x
    rts

; ---------------------------------------------------------------------------
; kbd_new_key: A = matrix index; emits the key and sets repeat tracking
; ---------------------------------------------------------------------------
kbd_new_key:
    sta cz_a
    jsr kbd_code_idx
    bne @nonzero
    rts
@nonzero:
    cmp #K_HOME
    beq @emit
    cmp #$86
    bcs @emit
    lda cz_a
    sta kbd_hold_idx
    lda #0
    sta kbd_repeat_ticks
@emit:
    lda cz_a
    jmp kbd_emit_idx

; ---------------------------------------------------------------------------
; kbd_emit_idx: A = matrix index -> queue mapped byte(s)
; ---------------------------------------------------------------------------
kbd_emit_idx:
    jsr kbd_code_idx
    cmp #0
    beq @done
    cmp #$80
    bcs @special
    ; control transform for letters a-z
    ldy kbd_ctrl
    beq kbd_push_a
    cmp #'a'
    bcc kbd_push_a
    cmp #'z'+1
    bcs kbd_push_a
    and #$1F
    jmp kbd_push_a
@special:
    cmp #K_DISC
    beq @disc
    cmp #K_SBUP
    bcs @sbkey
    sec
    sbc #$80
    asl a
    tax
    lda kbd_specials,x
    sta cz_p0
    lda kbd_specials+1,x
    sta cz_p0+1
    jmp kbd_push_cstr
@sbkey:
    sec
    sbc #$91              ; K_SBUP -> 1, K_SBDN -> 2
    sta sb_key
    rts
@disc:
    lda #1
    sta kbd_disc
@done:
    rts

; ---------------------------------------------------------------------------
; kbd_scan: scan the matrix, process edges, repeat and queue bytes
; ---------------------------------------------------------------------------
kbd_scan:
    ; --- scan all 8 columns ---
    lda #$FE
    sta cz_a
    ldx #0
@col:
    lda cz_a
    sta CIA_DC00
    nop
    nop
    nop
    nop
    lda CIA_DC01
    eor #$FF
    sta kbd_cur,x
    lda cz_a
    asl a
    ora #1
    sta cz_a
    inx
    cpx #8
    bne @col
    lda #$FF
    sta CIA_DC00

    ; --- modifier state ---
    lda kbd_cur+1
    and #$80              ; LSHIFT
    sta cz_c
    lda kbd_cur+6
    and #$10              ; RSHIFT
    ora cz_c
    sta kbd_shift
    lda kbd_cur+7
    and #$04              ; CTRL
    sta cz_c
    lda kbd_cur+7
    and #$20              ; C=
    ora cz_c
    sta kbd_ctrl

    ; --- 10 Hz tick from CIA1 TOD tenths ---
    lda CIA_TOD_HOUR      ; latch TOD registers
    lda CIA_TOD_TENTHS
    and #$0F
    cmp kbd_last_tod
    beq @notick
    sta kbd_last_tod
    lda #1
    bne @tick_set
@notick:
    lda #0
@tick_set:
    sta kbd_n

    ; --- key edges ---
    ldx #0                ; column
@colloop:
    lda kbd_cur,x
    sta cz_a
    lda kbd_prev,x
    eor #$FF
    and cz_a
    sta cz_c              ; new-key bit mask for this column
    lda cz_a
    sta kbd_prev,x
    ldy #0                ; bit
@bitloop:
    lda cz_c
    and kbd_bitmask,y
    beq @nobit
    ; index = x*8 + y in A.  Y stays the bit counter and is saved across
    ; the call (kbd_new_key / kbd_push_cstr use Y and X).
    txa
    pha                   ; save column X
    asl a
    asl a
    asl a
    sta cz_b
    tya
    pha                   ; save bit Y
    ora cz_b              ; A = x*8 + y
    jsr kbd_new_key
    pla
    tay                   ; restore Y
    pla
    tax                   ; restore X
@nobit:
    iny
    cpy #8
    bne @bitloop
    inx
    cpx #8
    bne @colloop

    ; --- auto-repeat ---
    lda kbd_hold_idx
    cmp #$FF
    beq @done
    ; still held?
    lda kbd_hold_idx
    and #7
    tay
    lda kbd_bitmask,y
    sta cz_b
    lda kbd_hold_idx
    lsr a
    lsr a
    lsr a
    tay
    lda kbd_cur,y
    and cz_b
    bne @held
    lda #$FF
    sta kbd_hold_idx
    rts
@held:
    lda kbd_n
    beq @done
    lda kbd_repeat_ticks
    cmp #200
    bcs @rep
    inc kbd_repeat_ticks
@rep:
    lda kbd_repeat_ticks
    cmp #4
    bcc @done
    lda kbd_hold_idx
    jsr kbd_emit_idx
@done:
    rts

; ---------------------------------------------------------------------------
; kbd_get: pop one queued byte; C=1 and A=byte, or C=0 when empty
; ---------------------------------------------------------------------------
kbd_get:
    lda kbd_qlen
    beq @empty
    lda kbd_q
    sta cz_cur
    ldy kbd_qlen
    dey
    beq @last
    ldx #0
@sh:
    lda kbd_q+1,x
    sta kbd_q,x
    inx
    dey
    bne @sh
@last:
    dec kbd_qlen
    lda cz_cur
    sec
    rts
@empty:
    clc
    rts

; ---------------------------------------------------------------------------
; kbd_wait_ascii: wait for a printable ASCII byte (menus / TOFU prompt)
;   out: C=1 A=byte, or C=0 when the disconnect combo was pressed
; ---------------------------------------------------------------------------
kbd_wait_ascii:
    jsr kbd_scan
    lda kbd_disc
    bne @disc
    jsr kbd_get
    bcc kbd_wait_ascii
    cmp #$20
    bcc kbd_wait_ascii
    cmp #$7F
    bcs kbd_wait_ascii
    sec
    rts
@disc:
    lda #0
    sta kbd_disc
    clc
    rts

; ---------------------------------------------------------------------------
; key map tables (64 entries each)
; ---------------------------------------------------------------------------
kbd_bitmask:
    .byte $01, $02, $04, $08, $10, $20, $40, $80

kbd_map_lo:
    ; col0: DEL RETURN RIGHT F7 F1 F3 F5 DOWN
    .byte K_DEL, $0D, K_RIGHT, K_F7, K_F1, K_F3, K_F5, K_DOWN
    ; col1: 3 w a 4 z s e LSHIFT
    .byte '3', 'w', 'a', '4', 'z', 's', 'e', 0
    ; col2: 5 r d 6 c f t x
    .byte '5', 'r', 'd', '6', 'c', 'f', 't', 'x'
    ; col3: 7 y g 8 b h u v
    .byte '7', 'y', 'g', '8', 'b', 'h', 'u', 'v'
    ; col4: 9 i j 0 m k o n
    .byte '9', 'i', 'j', '0', 'm', 'k', 'o', 'n'
    ; col5: + p l - . : @ ,
    .byte '+', 'p', 'l', '-', '.', ':', '@', ','
    ; col6: \ * ; HOME RSHIFT = ^ /
    .byte '\', '*', ';', K_HOME, 0, '=', '^', '/'
    ; col7: 1 ` CTRL 2 SPACE C= q RUN/STOP
    .byte '1', '`', 0, '2', ' ', 0, 'q', K_ESC

kbd_map_hi:
    ; col0: (DEL->INS) RETURN (RIGHT->LEFT) F7 F1 F3 F5 (DOWN->UP)
    .byte K_INS, $0D, K_LEFT, K_F7, K_F1, K_F3, K_F5, K_UP
    ; col1: # W A $ Z S E
    .byte '#', 'W', 'A', '$', 'Z', 'S', 'E', 0
    ; col2: % R D ^ C F T X
    .byte '%', 'R', 'D', '^', 'C', 'F', 'T', 'X'
    ; col3: & Y G * B H U V
    .byte '&', 'Y', 'G', '*', 'B', 'H', 'U', 'V'
    ; col4: ( I J ) M K O N
    .byte '(', 'I', 'J', ')', 'M', 'K', 'O', 'N'
    ; col5: + P L _ > [ @ <
    .byte '+', 'P', 'L', '_', '>', '[', '@', '<'
    ; col6: | * ] (HOME->CLS) = + ~ ?
    .byte '|', '*', ']', K_CLS, 0, '+', '~', '?'
    ; col7: ! ~ 2 @ SPACE Q
    .byte '!', '~', 0, '@', ' ', 0, 'Q', K_ESC

; ---------------------------------------------------------------------------
; special key sequences
; ---------------------------------------------------------------------------
s_up:    .byte $1B, '[', 'A', 0
s_down:  .byte $1B, '[', 'B', 0
s_right: .byte $1B, '[', 'C', 0
s_left:  .byte $1B, '[', 'D', 0
s_home:  .byte $1B, '[', 'H', 0
s_del:   .byte $7F, 0
s_f1:    .byte $1B, 'O', 'P', 0
s_f2:    .byte $1B, 'O', 'Q', 0
s_f3:    .byte $1B, 'O', 'R', 0
s_f4:    .byte $1B, 'O', 'S', 0
s_f5:    .byte $1B, '[', '1', '5', '~', 0
s_f6:    .byte $1B, '[', '1', '7', '~', 0
s_f7:    .byte $1B, '[', '1', '8', '~', 0
s_f8:    .byte $1B, '[', '1', '9', '~', 0
s_esc:   .byte $1B, 0
s_ins:   .byte $1B, '[', '2', '~', 0
s_none:  .byte 0
s_cls:   .byte $1B, '[', '2', 'J', 0

kbd_specials:
    .word s_up, s_down, s_right, s_left, s_home, s_del, s_f1, s_f2
    .word s_f3, s_f4, s_f5, s_f6, s_f7, s_f8, s_esc, s_ins
    .word s_none, s_cls
