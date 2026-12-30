; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; scrollback.s - REU line scrollback for the interactive session
;
; Every line the terminal scrolls off the top of the session area (grid row
; 1, the line t_scroll_up discards) is copied into the C64 Ultimate's RAM
; Expansion Unit.  Up to 4 MB are used (64 banks = the cap), sized to what the
; REU actually has:
;
;   REU bank 0          live-screen scratch while the scrollback view is
;                       open (24 line records, offset 0)
;   REU bank 2          P-256 comb table + cache header (reu_cache.s)
;   REU bank 3          known-host table (hostkeys.s)
;   REU banks 4..sb_last  scrollback ring (contiguous)
;
; sb_start probes the REU size: it writes $5A to bank 0 offset $FF00, then
; for k = 4, 8, 16, 32, 64 writes $A5 to bank k and reads bank 0 back.  The
; first k that changed bank 0 aliases bank 0, so the REU has k 64 KB banks
; (the C64U REU only decodes the low log2(size) address bits; the status
; register's size bits are not usable - a C64U reports the same value for
; every size).  sb_last = k - 1, capped at 63 when k > 64 (60 ring banks =
; 3.75 MB on a 16 MB C64U, 3.5 MB on a 4 MB one).  Sizes below 8 banks
; (512 KB) leave the scrollback off (sb_last = 3, below the 7 that a
; usable ring needs); the session still works.
;
; A line record is TCOLS chars, TCOLS attrs and (40-column build) TCOLS
; colours: 120 bytes (40-col) / 160 bytes (80-col).  Records never straddle a
; bank: each bank holds K = floor(65536 / LINE) whole lines (546 / 409).
;
; Viewing: C=+SHIFT+CRSR opens the scrollback view with the 24 lines
; immediately above the live screen (only when at least 24 lines have
; scrolled).  C=+SHIFT+CRSR pages back, C=+CRSR pages forward, and
; C=+CRSR on the newest page, RUN/STOP or ESC returns to the live screen.
; While viewing, the live grid is parked in REU bank 0 and the grid shows
; scrollback records; the live cursor is hidden by setting t_col = $FF
; (render.s never matches it) and restored on exit.  The terminal parser
; state is never touched by the view.  Channel data arriving while the view
; is open closes the view first (sb_feed) and then feeds the live screen, so
; output always wins over browsing.
;
; sb_q is the view position: the number of records from the write cursor
; back to the top of the 24-line window.  Opening the view sets sb_q = 24
; (the 24 lines above the live screen).  Paging back adds 24 and clamps at
; sb_q = sb_cnt (the oldest page: lines 0..23, full 24-row windows, no
; blanks, nothing read outside written records); paging forward subtracts
; 24, clamping at 24 when the view had been clamped at the oldest page, and
; leaves the view when sb_q reaches 0 (the newest page was shown).  sb_draw
; steps sb_q records back from the write cursor and fetches 24 lines into
; rows 1..24.
;
; State lives in zero-page slots that only the KEX handshake and public-key
; auth use (see ssh_zp.s), so session-time addressing is 2 bytes; sb_last
; stays in BSS (zeroed at boot) so capture is off outside sessions.
;
; ZP scratch convention (all cz_*; no other module state is live across
; these calls): cz_a array counter, cz_b row count, cz_d REU bank, cz_e
; command, cz_f/cz_g REU offset, cz_h/cz_i grid offset, cz_p0 C64 address,
; cz_p1 step counter.
; ===========================================================================

.import term_chars
.import t_col
.import kbd_get, term_feed_buf, reu_wait
.import rx_pkt
.import t_mark_all, s_sess_txt
.importzp cz_a, cz_b, cz_d, cz_e, cz_f, cz_g, cz_h, cz_i
.importzp cz_p0, cz_p1
.importzp sb_off, sb_cnt, sb_bank, sb_full, sb_mode, sb_key, sb_q, sb_col

.export sb_start, sb_stop, sb_feed, sb_keys, sb_capture, sb_last

.ifdef BUILD40
TCOLS   = 40
LINE    = 120                  ; 40 chars + 40 attrs + 40 colours
KLINE   = 65520                ; 546 lines per 64 KB bank
MAXOFF  = 65400                ; KLINE - LINE
GRID    = 1000                 ; bytes per grid array (25 x 40)
NARR    = 3                    ; grid arrays per line: chars, attrs, colours
.else
TCOLS   = 80
LINE    = 160                  ; 80 chars + 80 attrs
KLINE   = 65440                ; 409 lines per 64 KB bank
MAXOFF  = 65280                ; KLINE - LINE
GRID    = 2000                 ; bytes per grid array (25 x 80)
NARR    = 2                    ; grid arrays per line: chars, attrs
.endif

; REU registers
REU_COMMAND = $DF01
REU_C64LO   = $DF02
REU_C64HI   = $DF03
REU_ADDRLO  = $DF04
REU_ADDRMID = $DF05
REU_ADDRHI  = $DF06
REU_LENLO   = $DF07
REU_LENHI   = $DF08
REU_IRQMASK = $DF09
REU_ADDRCTL = $DF0A

STASH_CMD   = $90
FETCH_CMD   = $91

; ---------------------------------------------------------------------------
; BSS state: only sb_last (zeroed at boot; < 7 = scrollback off outside a
; session, so terminal scrolling while connecting never touches the REU).
; ---------------------------------------------------------------------------
.segment "BSS_SB"
sb_last:  .res 1               ; last ring bank; < 7 (0 at boot) = off
.assert * <= $FFF9, error, "BSS overflows into the vectors"

; ---------------------------------------------------------------------------
; segment selection: the 40-column build has one large free BANK hole (the
; moved APP buffers), the 80-column build spreads the module over the free
; BANK, HIGH, LOW and SPARE tails.
; ---------------------------------------------------------------------------
.macro SBB
    .segment "SB_CODE"
.endmacro
.macro SBL
    .segment "SB_LOW"
.endmacro
.macro SBS
    .segment "SB_SPARE"
.endmacro
.ifdef BUILD80
.macro SBH
    .segment "SB_HIGH"
.endmacro
.else
.macro SBH
    .segment "SB_CODE"
.endmacro
.endif
; 80-col: SB_RODATA (28 B of scrollback strings) fills LOW's 28-byte tail
; exactly ($1FE4-$1FFF), freeing 28 bytes in the full BANK area (net_write's
; sent validation); the 40-col build has BANK room and keeps it there.
.ifdef BUILD80
.macro SBR
    .segment "SB_LOW"
.endmacro
.else
.macro SBR
    .segment "SB_RODATA"
.endmacro
.endif

; ---------------------------------------------------------------------------
; sb_dma: one REU transfer of TCOLS bytes.  in: Y = STASH_CMD / FETCH_CMD,
; cz_p0 = C64 address, cz_d = REU bank, cz_f/cz_g = REU offset.  Waits for
; END OF BLOCK.  Clobbers A, X, Y (reu_wait uses X/Y): callers keep nothing
; in registers across it.  REU_IRQMASK and REU_ADDRCTL are zeroed once in
; sb_start (only scrollback touches the REU during a session).
; ---------------------------------------------------------------------------
SBB
sb_dma:
    lda cz_p0
    sta REU_C64LO
    lda cz_p0+1
    sta REU_C64HI
    lda cz_f
    sta REU_ADDRLO
    lda cz_g
    sta REU_ADDRMID
    lda cz_d
    sta REU_ADDRHI
    lda #TCOLS
    sta REU_LENLO
    lda #0
    sta REU_LENHI
    sty REU_COMMAND            ; Y = STASH_CMD / FETCH_CMD
    jmp reu_wait

; ---------------------------------------------------------------------------
; sb_lxfer: transfer one line record between the grid row at grid offset
; cz_h/cz_i (term_chars + offset) and REU (cz_d, cz_f/cz_g).  in: A =
; STASH_CMD (grid -> REU) or FETCH_CMD (REU -> grid).  The grid arrays are
; contiguous with stride GRID (chars, attrs[, colours]); the REU record
; advances TCOLS per array, so on return cz_f/cz_g point at the next record
; (start + LINE).  Clobbers A, X, Y, cz_a, cz_e, cz_p0; preserves cz_b,
; cz_d, cz_h, cz_i.
; ---------------------------------------------------------------------------
sb_lxfer:
    sta cz_e
    lda cz_h
    clc
    adc #<term_chars           ; cz_p0 = term_chars + grid offset
    sta cz_p0
    lda cz_i
    adc #>term_chars
    sta cz_p0+1
    lda #NARR
    sta cz_a
@l:
    ldy cz_e
    jsr sb_dma
    lda cz_f
    clc
    adc #TCOLS
    sta cz_f
    bcc @nc
    inc cz_g
@nc:
    lda cz_p0
    clc
    adc #<GRID
    sta cz_p0
    lda cz_p0+1
    adc #>GRID
    sta cz_p0+1
    dec cz_a
    bne @l
    rts

; ---------------------------------------------------------------------------
; sb_step: advance the record cursor cz_d/cz_f/cz_g by one line; at the end
; of a bank (KLINE) wrap the offset to 0 and take the next bank, wrapping
; from sb_last back to bank 4 with C=1 (the ring is full).
; ---------------------------------------------------------------------------
sb_step:
    lda cz_f
    cmp #<KLINE
    lda cz_g
    sbc #>KLINE
    bcc @no
    lda #0
    sta cz_f
    sta cz_g
    lda cz_d
    cmp sb_last
    bcc @inc
    lda #4
    sta cz_d
    sec
    rts
@inc:
    inc cz_d
@no:
    clc
    rts

; ---------------------------------------------------------------------------
; sb_rows: transfer cz_b line records (sb_lxfer + sb_step), advancing the
; grid offset by TCOLS per row.  in: cz_e = command, cz_b = rows,
; cz_d/cz_f/cz_g = REU cursor, cz_h/cz_i = grid cursor.
; ---------------------------------------------------------------------------
SBB
sb_rows:
@l:
    lda cz_e
    jsr sb_lxfer
    jsr sb_step
    lda cz_h
    clc
    adc #TCOLS
    sta cz_h
    bcc @nc
    inc cz_i
@nc:
    dec cz_b
    bne @l
    rts

; ---------------------------------------------------------------------------
; sb_live: park (STASH_CMD) or restore (FETCH_CMD) the live grid rows 1..24
; in REU bank 0 offset 0.  in: A = command.  Clobbers the ZP scratch.
; ---------------------------------------------------------------------------
SBH
sb_live:
    sta cz_e
    lda #0
    sta cz_d                   ; bank 0
    sta cz_f                   ; REU offset 0
    sta cz_g
    sta cz_i                   ; grid offset: row 1
    lda #TCOLS
    sta cz_h
    lda #24
    sta cz_b
    jmp sb_rows

; ---------------------------------------------------------------------------
; sb_start: probe the REU size and reset the ring for a new session.
; Called from run_connection after term_session_bar.
; ---------------------------------------------------------------------------
SBB
sb_start:
    ldx #7
    lda #0
@clr:
    sta a:sb_off,x             ; clear sb_off..sb_key (8 bytes)
    dex
    bpl @clr
    sta REU_IRQMASK            ; mask all REU interrupts
    sta REU_ADDRCTL            ; increment both addresses
    sta cz_d                   ; bank 0 for the initial $5A marker
    sta cz_f                   ; REU offset $FF00
    lda #$FF
    sta cz_g
    lda #4
    sta sb_bank
    lda #<rx_pkt
    sta cz_p0
    lda #>rx_pkt
    sta cz_p0+1
    lda #$5A
    sta rx_pkt
    ldy #STASH_CMD
    jsr sb_dma                 ; bank 0 ($FF00) = $5A
    lda #4
    sta cz_b                   ; candidate k (4, 8, 16, 32, 64)
@k:
    lda #$A5                   ; (the previous FETCH left $5A in rx_pkt)
    sta rx_pkt
    lda cz_b
    sta cz_d
    ldy #STASH_CMD
    jsr sb_dma                 ; bank k = $A5
    lda #0
    sta cz_d
    ldy #FETCH_CMD
    jsr sb_dma                 ; fetch bank 0 into rx_pkt
    lda rx_pkt
    cmp #$5A
    beq @next
    lda cz_b                   ; bank k aliases bank 0: k banks of 64 KB
    bne @set                   ; (sb_last = 3 for k = 4: no ring, disabled)
@next:
    lda cz_b
    asl a
    sta cz_b
    cmp #128
    bcc @k
    lda #64                    ; > 64 banks: cap the ring at 4 MB
@set:
    sec
    sbc #1
    sta sb_last
    rts

; ---------------------------------------------------------------------------
; sb_stop: session over (show_result) - disable capture and close the view.
; ---------------------------------------------------------------------------
SBL
sb_stop:
    lda #0
    sta sb_last
    sta sb_mode
    sta sb_key
    rts

; ---------------------------------------------------------------------------
; sb_capture: called at the top of t_scroll_up while the session is live
; (grid row 1 is the line the terminal is about to discard).  Copies it
; into the ring, advances the write cursor and counts it.  Does nothing
; when the scrollback is off (sb_last = 0).
; ---------------------------------------------------------------------------
SBB
sb_capture:
    lda sb_last
    cmp #7                     ; sb_last < 7: scrollback disabled (0 at boot)
    bcc @out
    lda sb_bank
    sta cz_d
    lda sb_off
    sta cz_f
    lda sb_off+1
    sta cz_g
    lda #TCOLS
    sta cz_h
    lda #0
    sta cz_i
    lda #STASH_CMD
    jsr sb_lxfer
    jsr sb_step
    lda cz_d
    sta sb_bank
    lda cz_f
    sta sb_off
    lda cz_g
    sta sb_off+1
    bcs @wrap
    lda sb_full
    bne @out                   ; ring full: the count stays at capacity
    inc sb_cnt
    bne @out
    inc sb_cnt+1
@out:
    rts
@wrap:
    ; the record just stored filled the last slot of the ring: it is the
    ; capacity-th line, so count it too (sb_cnt reaches capacity exactly)
    lda sb_full
    bne @full                  ; later wraps: already at capacity
    inc sb_cnt
    bne @full
    inc sb_cnt+1
@full:
    lda #1
    sta sb_full
    rts

; ---------------------------------------------------------------------------
; sb_draw: paint the 24-line view window (sb_q records back from the write
; cursor) into grid rows 1..24 and mark all rows dirty.  Works from the state; clobbers the
; ZP scratch.
; ---------------------------------------------------------------------------
SBH
sb_draw:
    lda sb_bank
    sta cz_d
    lda sb_off
    sta cz_f
    lda sb_off+1
    sta cz_g
    lda sb_q                   ; records back from the write cursor
    sta cz_p1
    lda sb_q+1
    sta cz_p1+1
@back:
    lda cz_f
    sec
    sbc #<LINE
    sta cz_f
    lda cz_g
    sbc #>LINE
    sta cz_g
    bcs @dec
    lda #<MAXOFF               ; previous bank's last line
    sta cz_f
    lda #>MAXOFF
    sta cz_g
    lda cz_d
    cmp #4
    bne @pv
    lda sb_last
    sta cz_d
    jmp @dec
@pv:
    dec cz_d
@dec:
    lda cz_p1
    bne @d1
    dec cz_p1+1
@d1:
    dec cz_p1
    lda cz_p1
    ora cz_p1+1
    bne @back
@done:
    lda #TCOLS                 ; grid offset of row 1
    sta cz_h
    lda #0
    sta cz_i
    lda #24
    sta cz_b
    lda #FETCH_CMD
    sta cz_e
    jsr sb_rows
    jmp t_mark_all

; ---------------------------------------------------------------------------
; sb_feed: replacement for term_feed_buf in session_msg's CHANNEL_DATA path.
; Incoming output closes the scrollback view first, then feeds the live
; screen.
; ---------------------------------------------------------------------------
SBS
sb_feed:
    lda sb_mode
    beq @plain
    jsr sb_exit
@plain:
    jmp term_feed_buf

; ---------------------------------------------------------------------------
; sb_bar: write the NUL-terminated string at A/X into grid row 0, padded
; with spaces to the full width.  Row 0's attribute/colour cells were set
; once by term_session_bar (reverse video), which the terminal never
; overwrites while t_bar = 1.  The caller marks the rows dirty afterwards.
; Callers: sb_keys (s_sb_bar), sb_exit (s_sess_txt).
; ---------------------------------------------------------------------------
SBH
sb_bar:
    sta cz_p0
    stx cz_p0+1
    ldx #0
    ldy #0
@l:
    lda (cz_p0),y
    beq @pad
    iny
    bne @put
@pad:
    lda #' '
@put:
    sta term_chars,x
    inx
    cpx #TCOLS
    bne @l
    rts

; ---------------------------------------------------------------------------
; sb_keys: called from session_loop after kbd_scan/kbd_disc.  Handles a
; pending C=+SHIFT+CRSR / C=+CRSR key (sb_key: 1 = page back, 2 = forward):
; in the live session either one opens the view, and while the view is open
; sb_view pages with them.  While viewing, kbd_q is drained (RUN/STOP = ESC
; leaves the view; other keys are dropped so nothing leaks into the shell).
; ---------------------------------------------------------------------------
SBB
sb_keys:
    lda sb_mode
    beq @live
    jmp sb_view
@live:
    lda sb_key
    beq @ret
    ldx #0
    stx sb_key
    lda sb_cnt                 ; fewer than 24 lines: nothing to page yet
    cmp #24
    lda sb_cnt+1
    sbc #0
    bcc @ret
@open:
    lda #1
    sta sb_mode
    lda #24
    sta sb_q
    stx sb_q+1
    lda t_col
    sta sb_col
    lda #$FF
    sta t_col                  ; hide the live cursor in the view
    lda #STASH_CMD
    jsr sb_live
    lda #<s_sb_bar
    ldx #>s_sb_bar
    jsr sb_bar
    jmp sb_draw
@ret:
    rts

; sb_view: the view is open (sb_mode != 0).  sb_q: 24 = newest page.
SBH
sb_view:
    lda sb_key
    beq @drain
    ldx #0
    stx sb_key
    cmp #2
    beq @fwd
    ; page back: sb_q += 24, clamped to sb_cnt (oldest page = lines 0..23)
    lda sb_q
    clc
    adc #24
    sta sb_q
    lda sb_q+1
    adc #0
    sta sb_q+1
    lda sb_q
    cmp sb_cnt
    lda sb_q+1
    sbc sb_cnt+1
    bcc @draw
    lda sb_cnt
    sta sb_q
    lda sb_cnt+1
    sta sb_q+1
@draw:
    jmp sb_draw
@fwd:
    ; page forward: sb_q -= 24; 0 leaves the view, 1..23 clamps back to 24
    lda sb_q
    sec
    sbc #24
    sta sb_q
    lda sb_q+1
    sbc #0
    sta sb_q+1
    lda sb_q+1
    bne @draw
    lda sb_q
    beq sb_exit
    cmp #24
    bcs @draw
    lda #24
    sta sb_q
    jmp @draw
@drain:
    jsr kbd_get
    bcc sb_view_ret
    cmp #$1B
    bne @drain
    ; RUN/STOP (ESC): leave the view (falls through into sb_exit)
sb_exit:                   ; leave the view: restore the live screen + bar
    lda #0
    sta sb_mode
    lda #FETCH_CMD
    jsr sb_live
    lda sb_col
    sta t_col
    lda #<s_sess_txt
    ldx #>s_sess_txt
    jsr sb_bar
    jmp t_mark_all
sb_view_ret:
    rts

; ---------------------------------------------------------------------------
; strings
; ---------------------------------------------------------------------------
SBR
s_sb_bar:
.ifdef BUILD40
    .byte "C=+CRSR page  STOP live", 0
.else
    .byte "C=+CRSR page  RUN/STOP live", 0
.endif
