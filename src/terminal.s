; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; terminal.s - VT100/ANSI terminal grid for the C64SSH client
;
; Width-agnostic cell grid: 40x25 (t_cols=40, colour per cell) or 80x25
; (t_cols=80, monochrome theme).  term_chars/term_attr hold 2000 cells;
; term_color holds the 1000 40-column colour bytes ((fg<<4)|bg).
;
; Attributes per cell: bit0 reverse, bit1 bold, bit2 underline.
; t_fg/t_bg hold C64 palette indices (0..15), already mapped from ANSI.
;
; SGR colour mapping (40-column build): one 256-entry ANSI palette table
; (t_ansi_tab) maps ANSI 30-37/90-97, 256-colour indices (38;5;N, 48;5;N)
; and truecolor (38;2;R;G;B, 48;2;R;G;B, quantised to the 6x6x6 cube /
; 24-step grey ramp first) to the nearest C64 colour.  Up to 8 CSI
; parameters are kept (t_vt_p0..t_vt_p7) so a full 38;2;R;G;B sequence
; fits even after leading attributes; a 9th or later parameter is
; swallowed (t_vt_priv bit 7), never merged into p7; extended-colour
; sub-parameters are consumed, never mis-read as SGR codes.
;
; VT100 subset: CR LF BS TAB BEL FF SO SI, ESC ( B / ESC ( 0 (DEC
; graphics), ESC 7/8/8/ D/E/M/c, CSI A B C D E F G d H f J K L M m P @ X s u
; (L/M = insert/delete lines at the cursor row, terminal area only).
; UTF-8 input is decoded for Latin-1 / common punctuation (2-byte) and
; for 3-byte E2 xx yy sequences (U+2000..U+2FFF) the right-pointing prompt
; arrows (❯ › → ➜ ▶ …) print '>' via s_utf8_gt_tab in BANK, everything
; else as '?'; other 3/4-byte sequences are skipped as '?'.
; OSC strings are ignored up to BEL/ST; DCS
; (ESC P ... ESC \) is skipped like OSC.  CSI c (Primary Device Attribute,
; DA1) is answered with ESC [ ? 1 ; 2 c queued through kbd_q so fish 4.x
; does not stall 10 s at startup; private-marker CSI (ESC [ ? ...) is ignored.
;
; Public entry points:
;   term_init        A = 40 or 80; resets grid, cursor, SGR, marks all dirty
;   term_feed_buf    feed (t_inp), t_inlen bytes through the parser
;   term_putc        A = byte
;   t_puts           print NUL-terminated string at (t_pp)
;   term_clear_home  erase screen, home cursor, reset SGR
; ===========================================================================

.import term_chars, term_attr, term_color
.import kbd_q, kbd_qlen
.import t_cols, t_row, t_col, t_fg, t_bg, t_attr, t_charset
.import t_vt_state, t_vt_np, t_vt_p0, t_vt_p1, t_vt_p2, t_vt_p3
.import t_vt_p4, t_vt_p5, t_vt_p6, t_vt_p7
.import t_vt_priv, t_wrap, t_save_row, t_save_col, t_dirty
.import t_bar
.import sb_capture
.importzp cz_a, cz_b, cz_c, cz_d, cz_e, cz_f, cz_p0, cz_p1, cz_p2

.export term_init, term_feed_buf, term_putc, t_puts, term_clear_home
.export term_session_bar, s_sess_bar, s_sess_txt
.export t_mark_all
.export t_pp, t_inp, t_inlen

.segment "BSS_APP"
t_pp:       .res 2
t_inp:      .res 2
t_inlen:    .res 2
t_idx:      .res 2        ; 16-bit cell index
t_ch:       .res 1        ; current character / CSI final byte
t_tmp:      .res 1
t_src:      .res 2        ; cell copy source index
t_dst:      .res 2        ; cell copy destination index
t_iter:     .res 2
t_cnt:      .res 2
t_lstart:   .res 2
t_rgb_tmp:  .res 1        ; scratch for rgb_to_c64
t_shift:    .res 2        ; row shift in cells for t_move_up_one/t_copy_back

; Width of the grid is a build-time constant: term_init is always called
; with 40 (BUILD40) or 80 (BUILD80), so every width test below is resolved
; by the assembler instead of a runtime compare on t_cols.
.ifdef BUILD40
TERMCOLS = 40
.else
TERMCOLS = 80
.endif

.segment "TERM_CODE"

; ---------------------------------------------------------------------------
; small helpers
; ---------------------------------------------------------------------------

; t_total: cz_d:cz_c = 25 * t_cols (1000 or 2000)
t_total:
.ifdef BUILD40
    lda #<1000
    sta cz_c
    lda #>1000
    sta cz_d
.else
    lda #<2000
    sta cz_c
    lda #>2000
    sta cz_d
.endif
    rts

; t_mulcols: A = row count (0..24) -> cz_d:cz_c = A * TERMCOLS
; A*40 = (A*5)<<3 and A*80 = (A*5)<<4; A*5 <= 120 so one byte holds it.
t_mulcols:
    sta t_tmp
    asl a
    asl a
    clc
    adc t_tmp                ; 5*A
    tax
.ifdef BUILD40
    lsr a
    lsr a
    lsr a
    lsr a
    lsr a                    ; hi = (5*A)>>5
    sta cz_d
    txa
    asl a
    asl a
    asl a                    ; lo = (5*A)<<3
    sta cz_c
.else
    lsr a
    lsr a
    lsr a
    lsr a                    ; hi = (5*A)>>4
    sta cz_d
    txa
    asl a
    asl a
    asl a
    asl a                    ; lo = (5*A)<<4
    sta cz_c
.endif
    rts

; t_index: t_row/t_col -> t_idx ((t_row + t_bar) * t_cols + col)
; t_bar (0 or 1) is the reserved top row holding the session command bar;
; the terminal itself always addresses rows 0..24-t_bar.
; Clobbers A, X, t_tmp, cz_c, cz_d.
t_index:
    lda t_row
    clc
    adc t_bar                ; grid row = terminal row + reserved bar
    jsr t_mulcols            ; cz_d:cz_c = gridrow * TERMCOLS
    lda cz_c
    clc
    adc t_col
    sta t_idx
    lda cz_d
    adc #0
    sta t_idx+1
    rts

; t_mark_row: A = row (0..24), set dirty bit
t_mark_row:
    tax
    and #7
    tay
    lda t_bitmask,y
    sta cz_a
    txa
    lsr a
    lsr a
    lsr a
    tax
    lda t_dirty,x
    ora cz_a
    sta t_dirty,x
    rts

t_bitmask:
    .byte $01, $02, $04, $08, $10, $20, $40, $80

t_mark_all:
    lda #$FF
    sta t_dirty
    sta t_dirty+1
    sta t_dirty+2
    lda #$01
    sta t_dirty+3
    rts

; t_ptr_idx: A/X = base pointer -> cz_p0 = base + t_idx
t_ptr_idx:
    clc
    adc t_idx
    sta cz_p0
    txa
    adc t_idx+1
    sta cz_p0+1
    rts

; t_add_idx: cz_p0 = cz_p0 + t_idx
t_add_idx:
    lda cz_p0
    clc
    adc t_idx
    sta cz_p0
    lda cz_p0+1
    adc t_idx+1
    sta cz_p0+1
    rts

; t_fill_array: fill cz_d:cz_c bytes at (cz_p0) with A
t_fill_array:
    ldy #0
    ldx cz_d
    beq @tail
@page:
    sta (cz_p0),y
    iny
    bne @page
    inc cz_p0+1
    dex
    bne @page
@tail:
    ldx cz_c
    beq @done
@l:
    sta (cz_p0),y
    iny
    dex
    bne @l
@done:
    rts

; t_fill_run: blank cz_d:cz_c cells starting at t_idx using current SGR
t_fill_run:
    lda #<term_chars
    ldx #>term_chars
    jsr t_ptr_idx
    lda #' '
    jsr t_fill_array
    lda #<term_attr
    ldx #>term_attr
    jsr t_ptr_idx
    lda t_attr
    jsr t_fill_array
.ifdef BUILD40
    lda #<term_color
    ldx #>term_color
    jsr t_ptr_idx
    lda t_fg
    asl a
    asl a
    asl a
    asl a
    ora t_bg
    jsr t_fill_array
.endif
    rts

; t_store_cell: store glyph A at t_idx with current attr/colour, mark row dirty
t_store_cell:
    sta cz_d
    lda #<term_chars
    sta cz_p0
    lda #>term_chars
    sta cz_p0+1
    jsr t_add_idx
    ldy #0
    lda cz_d
    sta (cz_p0),y
    lda #<term_attr
    sta cz_p0
    lda #>term_attr
    sta cz_p0+1
    jsr t_add_idx
    lda t_attr
    sta (cz_p0),y
.ifdef BUILD40
    lda #<term_color
    sta cz_p0
    lda #>term_color
    sta cz_p0+1
    jsr t_add_idx
    lda t_fg
    asl a
    asl a
    asl a
    asl a
    ora t_bg
    ldy #0
    sta (cz_p0),y
.endif
    jmp t_mark_cur

; t_mark_cur: mark the current cursor row dirty (grid row = t_row + t_bar)
t_mark_cur:
    lda t_row
    clc
    adc t_bar
    jmp t_mark_row

; t_copy_cell: copy cell at index t_src to index t_dst
t_copy_cell:
    lda #<term_chars
    ldx #>term_chars
    jsr t_ptr_src
    lda #<term_chars
    ldx #>term_chars
    jsr t_ptr_dst
    ldy #0
    lda (cz_p0),y
    sta (cz_p1),y
    lda #<term_attr
    ldx #>term_attr
    jsr t_ptr_src
    lda #<term_attr
    ldx #>term_attr
    jsr t_ptr_dst
    ldy #0
    lda (cz_p0),y
    sta (cz_p1),y
.ifdef BUILD40
    lda #<term_color
    ldx #>term_color
    jsr t_ptr_src
    lda #<term_color
    ldx #>term_color
    jsr t_ptr_dst
    ldy #0
    lda (cz_p0),y
    sta (cz_p1),y
.endif
    rts

t_ptr_src:
    clc
    adc t_src
    sta cz_p0
    txa
    adc t_src+1
    sta cz_p0+1
    rts

t_ptr_dst:
    clc
    adc t_dst
    sta cz_p1
    txa
    adc t_dst+1
    sta cz_p1+1
    rts

; t_clear_no_home: erase the terminal area (grid rows t_bar..24), mark all
; dirty (cursor untouched)
t_clear_no_home:
    lda #0
    sta t_idx
    sta t_idx+1
    jsr t_total
    jsr t_bar_cnt            ; when t_bar=1 leave the command row alone
    lda t_bar
    beq @go
    lda t_cols
    sta t_idx                ; first terminal cell = grid row 1, col 0
@go:
    jsr t_fill_run
    jmp t_mark_all

; t_bar_cnt: cz_d:cz_c -= t_bar * t_cols (one row fewer to move/clear)
t_bar_cnt:
    lda t_bar
    beq @r
    lda cz_c
    sec
    sbc t_cols
    sta cz_c
    lda cz_d
    sbc #0
    sta cz_d
@r: rts

; t_clear: erase screen, home cursor
t_clear:
    jsr t_clear_no_home
    lda #0
    sta t_row
    sta t_col
    sta t_wrap
    rts

; ---------------------------------------------------------------------------
; scrolling
; ---------------------------------------------------------------------------
; t_shift_row: t_shift = TERMCOLS (one-row move)
t_shift_row:
    lda #TERMCOLS
    sta t_shift
    lda #0
    sta t_shift+1
    rts

; t_move_up_one: copy cz_d:cz_c bytes from (cz_p0 + t_shift) to (cz_p0)
t_move_up_one:
    lda cz_p0
    clc
    adc t_shift
    sta cz_p1
    lda cz_p0+1
    adc t_shift+1
    sta cz_p1+1
    ldy #0
    ldx cz_d
    beq @tail
@page:
    lda (cz_p1),y
    sta (cz_p0),y
    iny
    bne @page
    inc cz_p1+1
    inc cz_p0+1
    dex
    bne @page
@tail:
    ldx cz_c
    beq @done
@l:
    lda (cz_p1),y
    sta (cz_p0),y
    iny
    dex
    bne @l
@done:
    rts

; t_area_len: cz_d:cz_c = (24 - t_bar) * TERMCOLS, the cells a one-line
; scroll of the terminal area moves (everything below the first terminal row)
t_area_len:
    lda #24
    sec
    sbc t_bar
    jmp t_mulcols

; t_arr_up: move cz_d:cz_c bytes at offset t_idx up by t_shift in every
; grid array (chars, attr, and colour in the 40-column build)
t_arr_up:
    lda #<term_chars
    ldx #>term_chars
    jsr t_arr_up1
    lda #<term_attr
    ldx #>term_attr
    jsr t_arr_up1
.ifdef BUILD40
    lda #<term_color
    ldx #>term_color
    jsr t_arr_up1
.endif
    rts
t_arr_up1:
    jsr t_ptr_idx
    jmp t_move_up_one

; t_arr_down: move cz_d:cz_c bytes at offset t_idx down by t_shift in every
; grid array.  t_copy_back consumes cz_d:cz_c, so the length is parked in
; t_cnt and reloaded for each array.
t_arr_down:
    lda cz_c
    sta t_cnt
    lda cz_d
    sta t_cnt+1
    lda #<term_chars
    ldx #>term_chars
    jsr t_arr_down1
    lda #<term_attr
    ldx #>term_attr
    jsr t_arr_down1
.ifdef BUILD40
    lda #<term_color
    ldx #>term_color
    jsr t_arr_down1
.endif
    rts
t_arr_down1:
    jsr t_ptr_idx            ; A/X = array base (must run before A is reused)
    lda t_cnt
    sta cz_c
    lda t_cnt+1
    sta cz_d
    jmp t_copy_back

; t_scroll_up: scroll the terminal area (grid rows t_bar..24) up one line,
; clear the bottom line; grid row 0 (t_bar=1) is left untouched.
; scrollback.s hooks the top of this routine (jsr sb_capture) to copy grid
; row 1 - the line being discarded - into the REU ring before it is lost.
t_scroll_up:
    jsr sb_capture
    jsr t_shift_row
    jsr t_area_len
    lda #0                   ; t_idx = offset of the first terminal row
    sta t_idx
    sta t_idx+1
    lda t_bar
    beq @go
    lda #TERMCOLS            ; t_bar=1: grid row 1, skip the command row
    sta t_idx
@go:
    jsr t_arr_up
    ; clear the bottom grid row (row 24)
    lda #24
    jsr t_mulcols
    lda cz_c
    sta t_idx
    lda cz_d
    sta t_idx+1
    lda #TERMCOLS
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp t_mark_all

; t_scroll_down: scroll the terminal area (grid rows t_bar..24) down one
; line, clear its top line; grid row 0 (t_bar=1) is left untouched
t_scroll_down:
    jsr t_shift_row
    jsr t_area_len
    lda #0                   ; t_idx = offset of the first terminal row
    sta t_idx
    sta t_idx+1
    lda t_bar
    beq @go
    lda #TERMCOLS            ; t_bar=1: grid row 1, skip the command row
    sta t_idx
@go:
    jsr t_arr_down
    lda #TERMCOLS            ; t_idx still = first terminal row: clear it
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp t_mark_all

; ---------------------------------------------------------------------------
; IL (CSI Ps L) / DL (CSI Ps M): insert / delete Ps lines at the cursor row.
; Only the terminal area (grid rows t_bar..24) is affected; the cursor moves
; to column 0 of its row (ECMA-48).  Rows pushed past the bottom are lost;
; new lines are blank in the current SGR.
; ---------------------------------------------------------------------------
; t_lines_prep: shared setup for t_il / t_dl.  n = min(Ps, rows from the
; cursor to the bottom of the area).
; out: t_idx = cursor-row cell offset, t_shift = n * TERMCOLS,
;      cz_d:cz_c = (rows left to move) * TERMCOLS, Z=1 if that is 0
;      cz_a = clamped n, cz_f = rows from the cursor row to row 24
t_lines_prep:
    jsr t_count_p0           ; A = Ps (0 -> 1)
    sta cz_a
    lda t_row
    clc
    adc t_bar
    sta cz_e                 ; grid row of the cursor
    lda #25
    sec
    sbc cz_e
    sta cz_f                 ; rows from the cursor row to row 24
    cmp cz_a
    bcs @clamp
    sta cz_a                 ; n = everything from the cursor down
@clamp:
    lda cz_e
    jsr t_mulcols            ; grid row * TERMCOLS
    lda cz_c
    sta t_idx
    lda cz_d
    sta t_idx+1
    lda cz_a
    jsr t_mulcols            ; n * TERMCOLS -> t_shift
    lda cz_c
    sta t_shift
    lda cz_d
    sta t_shift+1
    lda cz_f
    sec
    sbc cz_a
    jsr t_mulcols            ; (rows below the block) * TERMCOLS
    lda cz_c
    ora cz_d
    rts

; t_il: CSI Ps L - insert Ps blank lines at the cursor row (shift down)
t_il:
    jsr t_lines_prep
    beq @blank
    jsr t_arr_down
@blank:
    lda t_shift
    sta cz_c
    lda t_shift+1
    sta cz_d
    jsr t_fill_run
    lda #0
    sta t_col
    sta t_wrap
    jmp t_mark_all

; t_dl: CSI Ps M - delete Ps lines at the cursor row (shift up, blank lines
; appear at the bottom of the terminal area)
t_dl:
    jsr t_lines_prep
    beq @blank
    jsr t_arr_up
@blank:
    ; blank the last n grid rows: offset (25 - n) * TERMCOLS
    lda #25
    sec
    sbc cz_a
    jsr t_mulcols
    lda cz_c
    sta t_idx
    lda cz_d
    sta t_idx+1
    lda t_shift
    sta cz_c
    lda t_shift+1
    sta cz_d
    jsr t_fill_run
    lda #0
    sta t_col
    sta t_wrap
    jmp t_mark_all

; t_copy_back: move cz_d:cz_c bytes from cz_p0 to cz_p0+t_shift (backwards)
t_copy_back:
    ; src_end = base + count - 1 ; dst_end = src_end + t_shift
    lda cz_p0
    clc
    adc cz_c
    sta cz_p1
    lda cz_p0+1
    adc cz_d
    sta cz_p1+1
    ; cz_p1 = base + count ; subtract 1
    lda cz_p1
    bne @n1
    dec cz_p1+1
@n1:
    dec cz_p1
    ; dst = src + t_shift
    lda cz_p1
    sta cz_p0
    lda cz_p1+1
    sta cz_p0+1
    clc
    lda cz_p0
    adc t_shift
    sta cz_p0
    lda cz_p0+1
    adc t_shift+1
    sta cz_p0+1
    ; loop cz_d:cz_c bytes, Y=0
@loop:
    ldy #0
    lda (cz_p1),y
    sta (cz_p0),y
    ; decrement src (cz_p1) and dst (cz_p0)
    lda cz_p1
    bne @d1
    dec cz_p1+1
@d1:
    dec cz_p1
    lda cz_p0
    bne @d2
    dec cz_p0+1
@d2:
    dec cz_p0
    lda cz_c
    bne @d3
    dec cz_d
@d3:
    dec cz_c
    lda cz_c
    ora cz_d
    bne @loop
    rts

; t_lf: line feed with scroll at the bottom of the terminal area
t_lf:
    lda #0
    sta t_wrap
    lda t_row
    clc
    adc t_bar                ; grid row = terminal row + reserved bar
    cmp #24
    bcs @scroll
    inc t_row
    rts
@scroll:
    jmp t_scroll_up

; ---------------------------------------------------------------------------
; cursor movement helpers (A = count for the move_* helpers)
; ---------------------------------------------------------------------------
t_move_up:
    sta cz_a
    lda t_row
    sec
    sbc cz_a
    bcs @ok
    lda #0
@ok:
    sta t_row
    lda #0
    sta t_wrap
    rts

t_move_down:
    sta cz_a
    lda t_row
    clc
    adc cz_a
    ; falls through to t_set_row

t_move_right:
    sta cz_a
    lda t_col
    clc
    adc cz_a
    cmp t_cols
    bcc @ok
    lda t_cols
    sec
    sbc #1
@ok:
    sta t_col
    lda #0
    sta t_wrap
    rts

t_move_left:
    sta cz_a
    lda t_col
    sec
    sbc cz_a
    bcs @ok
    lda #0
@ok:
    sta t_col
    lda #0
    sta t_wrap
    rts

; A = 1-based parameter (0 -> 1) -> A = count
t_count_p0:
    lda t_vt_p0
    bne @x
    lda #1
@x: rts

; t_set_row: A = candidate terminal row -> clamped to 0..24-t_bar,
; stored in t_row, t_wrap cleared (t_move_down falls through here)
t_set_row:
    sta cz_a
    clc
    adc t_bar
    cmp #25
    bcc @ok
    lda #24
    sec
    sbc t_bar
    sta t_row
    lda #0
    sta t_wrap
    rts
@ok:
    lda cz_a
    sta t_row
    lda #0
    sta t_wrap
    rts

; A = 1-based row parameter -> t_row clamped 0..24-t_bar (0 -> 0)
t_abs_row:
    beq @zero
    sec
    sbc #1
    jmp t_set_row
@zero:
    sta t_row
    sta t_wrap
    rts

; A = 1-based column parameter -> t_col clamped 0..cols-1 (0 -> 0)
t_abs_col:
    beq @zero
    sec
    sbc #1
    cmp t_cols
    bcc @ok
    lda t_cols
    sec
    sbc #1
@ok:
    sta t_col
    lda #0
    sta t_wrap
    rts
@zero:
    sta t_col
    sta t_wrap
    rts

; ---------------------------------------------------------------------------
; erase helpers (A = CSI parameter)
; ---------------------------------------------------------------------------
t_ed:
    cmp #1
    beq @ed1
    cmp #2
    bcs @all
    ; ED 0: cursor to end of screen
    jsr t_index
    jsr t_total
    lda cz_c
    sec
    sbc t_idx
    sta cz_c
    lda cz_d
    sbc t_idx+1
    sta cz_d
    jsr t_fill_run
    jmp t_mark_all
@all:
    jmp t_clear_no_home
@ed1:
    jsr t_index
    lda t_idx
    clc
    adc #1
    sta cz_c
    lda t_idx+1
    adc #0
    sta cz_d
    lda #0
    sta t_idx
    sta t_idx+1
    lda t_bar
    beq @ed1go
    lda cz_c                ; skip the reserved command row
    sec
    sbc t_cols
    sta cz_c
    lda cz_d
    sbc #0
    sta cz_d
    lda t_cols
    sta t_idx
@ed1go:
    jsr t_fill_run
    jmp t_mark_all

.ifdef BUILD80
.segment "TERM_COLD_H"
.else
.segment "TERM_COLD_B"
.endif
t_el:
    sta cz_b
    jsr t_index
    lda cz_b
    cmp #1
    beq @el1
    cmp #2
    bcs @el2
    ; EL 0: cursor to end of line
    lda t_cols
    sec
    sbc t_col
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp @mark
@el1:
    ; start of line to cursor
    lda t_idx
    sec
    sbc t_col
    sta t_idx
    lda t_idx+1
    sbc #0
    sta t_idx+1
    lda t_col
    clc
    adc #1
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp @mark
@el2:
    lda t_idx
    sec
    sbc t_col
    sta t_idx
    lda t_idx+1
    sbc #0
    sta t_idx+1
    lda t_cols
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
@mark:
    jmp t_mark_cur
.segment "TERM_CODE"

; DCH: delete N characters at cursor (shift line left)
.ifdef BUILD80
.segment "TERM_COLD_H"      ; cold terminal routines live in HIGH (80) / BANK (40)
.else
.segment "TERM_COLD_B"
.endif
t_dch:
    jsr t_count_p0
    sta cz_a
    jsr t_index
    lda t_cols
    sec
    sbc t_col
    sta t_cnt
    lda #0
    sta t_cnt+1
    lda cz_a
    cmp t_cnt
    bcs @blank_all
    ; move count = remaining - n cells left
    lda t_cnt
    sec
    sbc cz_a
    sta t_iter
    lda t_cnt+1
    sbc #0
    sta t_iter+1
    lda t_idx
    sta t_dst
    lda t_idx+1
    sta t_dst+1
    lda t_idx
    clc
    adc cz_a
    sta t_src
    lda t_idx+1
    adc #0
    sta t_src+1
@loop:
    lda t_iter
    ora t_iter+1
    beq @tail
    jsr t_copy_cell
    inc t_src
    bne @a1
    inc t_src+1
@a1:
    inc t_dst
    bne @a2
    inc t_dst+1
@a2:
    lda t_iter
    bne @a3
    dec t_iter+1
@a3:
    dec t_iter
    jmp @loop
@tail:
    ; blank the n cells at the line end, i.e. at t_dst (the copy loop has
    ; advanced it past the kept cells = cursor + count); t_iter is 0 here.
    lda t_dst
    sta t_idx
    lda t_dst+1
    sta t_idx+1
    lda cz_a
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp @mark
@blank_all:
    lda t_cnt
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
@mark:
    jmp t_mark_cur
.segment "TERM_CODE"

; ICH: insert N blank characters at cursor (shift line right)
t_ich:
    jsr t_count_p0
    sta cz_a
    jsr t_index
    lda t_cols
    sec
    sbc t_col
    sta t_cnt
    lda #0
    sta t_cnt+1
    lda cz_a
    cmp t_cnt
    bcs @blank
    lda t_cnt
    sec
    sbc cz_a
    sta t_iter
    lda t_cnt+1
    sbc #0
    sta t_iter+1
    ; src = idx + count - 1 ; dst = src + n
    lda t_idx
    clc
    adc t_iter
    sta t_src
    lda t_idx+1
    adc t_iter+1
    sta t_src+1
    lda t_src
    bne @s1
    dec t_src+1
@s1:
    dec t_src
    lda t_src
    clc
    adc cz_a
    sta t_dst
    lda t_src+1
    adc #0
    sta t_dst+1
@loop:
    lda t_iter
    ora t_iter+1
    beq @blank
    jsr t_copy_cell
    lda t_src
    bne @b1
    dec t_src+1
@b1:
    dec t_src
    lda t_dst
    bne @b2
    dec t_dst+1
@b2:
    dec t_dst
    lda t_iter
    bne @b3
    dec t_iter+1
@b3:
    dec t_iter
    jmp @loop
@blank:
    lda cz_a
    cmp t_cnt
    bcc @ok
    lda t_cnt
@ok:
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp t_mark_cur

; ECH: erase N characters at cursor
t_ech:
    jsr t_count_p0
    sta cz_a
    jsr t_index
    lda t_cols
    sec
    sbc t_col
    cmp cz_a
    bcs @use_n
    sta cz_a
@use_n:
    lda cz_a
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp t_mark_cur

; ---------------------------------------------------------------------------
; SGR (CSI m)
; ---------------------------------------------------------------------------
; Colour SGR (30-37, 39, 40-47, 49, 90-97, 100-107): in the 40-column
; build t_fg_tab (ANSI 30-37) and t_fg_bright (ANSI 90-97) are entries
; 0-7 and 8-15 of t_ansi_tab (BANK); the 80-column monochrome renderer
; has no per-cell colour, so those codes are parsed and ignored there
; (saves the tables and the lookups in LOW).
t_sgr:
    ldx #0
@sgr_loop:
    ; only the parameters actually sent: t_vt_np is the number of ';'
    ; separators, so parameters are t_vt_p0 .. t_vt_p[t_vt_np].  The
    ; trailing slots are zero-filled and must not be treated as explicit
    ; 0 (reset) values, otherwise ESC[7m would set reverse and the implicit
    ; 0 in the next slot would immediately clear it again.
    cpx t_vt_np
    bcc @sgr_cont           ; x < t_vt_np
    beq @sgr_cont           ; x == t_vt_np
    rts                     ; x > t_vt_np: no more parameters
@sgr_cont:
    lda t_vt_p0,x
    beq @j_reset
    cmp #30
    bcc @small
    cmp #38
    bcc @j_fg_n
    beq @j_ext_fg
    cmp #39
    beq @j_fg_def
    cmp #40
    bcc @j_next
    cmp #48
    bcc @j_bg_n
    beq @j_ext_bg
    cmp #49
    beq @j_bg_def
    cmp #90
    bcc @j_next
    cmp #98
    bcc @j_fg_b
    cmp #100
    bcc @j_next
    cmp #108
    bcc @j_bg_b
    jmp @next
@small:
    cmp #1
    beq @j_bold
    cmp #4
    beq @j_under
    cmp #7
    beq @j_rev
    cmp #22
    beq @j_nobold
    cmp #24
    beq @j_nounder
    cmp #27
    beq @j_norev
    jmp @next
@j_reset:   jmp @reset
@j_fg_n:    jmp @fg_n
@j_ext_fg:  jmp @ext_fg
@j_ext_bg:  jmp @ext_bg
@j_fg_def:  jmp @fg_def
@j_bg_n:    jmp @bg_n
@j_bg_def:  jmp @bg_def
@j_fg_b:    jmp @fg_b
@j_bg_b:    jmp @bg_b
@j_bold:    jmp @bold
@j_under:   jmp @under
@j_rev:     jmp @rev
@j_nobold:  jmp @nobold
@j_nounder: jmp @nounder
@j_norev:   jmp @norev
@j_next:    jmp @next
@reset:
    lda #0
    sta t_attr
    lda #15
    sta t_fg
    lda #0
    sta t_bg
    jmp @next
@bold:
    lda t_attr
    ora #2
    sta t_attr
    jmp @next
@nobold:
    lda t_attr
    and #$FD
    sta t_attr
    jmp @next
@under:
    lda t_attr
    ora #4
    sta t_attr
    jmp @next
@nounder:
    lda t_attr
    and #$FB
    sta t_attr
    jmp @next
@rev:
    lda t_attr
    ora #1
    sta t_attr
    jmp @next
@norev:
    lda t_attr
    and #$FE
    sta t_attr
    jmp @next
.ifdef BUILD40
@fg_n:
    sec
    sbc #30
    tay
    lda t_fg_tab,y
    sta t_fg
    jmp @next
@bg_n:
    sec
    sbc #40
    tay
    lda t_fg_tab,y
    sta t_bg
    jmp @next
@fg_b:
    sec
    sbc #90
    tay
    lda t_fg_bright,y
    sta t_fg
    jmp @next
@bg_b:
    sec
    sbc #100
    tay
    lda t_fg_bright,y
    sta t_bg
    jmp @next
@fg_def:
    lda #15
    sta t_fg
    jmp @next
@bg_def:
    lda #0
    sta t_bg
    jmp @next
.else
@fg_n:
@bg_n:
@fg_b:
@bg_b:
@fg_def:
@bg_def:
    jmp @next             ; 80-column monochrome: no per-cell colour
.endif

; --- extended colour: 38 (foreground) / 48 (background) --------------------
; ESC [ 38 ; 5 ; N m (256-colour index) and ESC [ 38 ; 2 ; R ; G ; B m
; (truecolor), and the 48 variants for the background.  t_sgr_ext (in
; BANK, shared by both builds) consumes the sub-parameters so they can
; never be mis-read as SGR codes, maps the colour in the 40-column build,
; and returns X = the last consumed parameter so the SGR loop continues.
@ext_fg:
    lda #0
    sta cz_d
    jmp @ext_go
@ext_bg:
    lda #1
    sta cz_d
@ext_go:
    jsr t_sgr_ext
    jmp @next
@next:
    inx
    jmp @sgr_loop
@sgr_done:
    rts

; ---------------------------------------------------------------------------
; CSI handlers (dispatched through t_csi_tab)
; ---------------------------------------------------------------------------
tc_A:
    jsr t_count_p0
    jmp t_move_up
tc_B:
    jsr t_count_p0
    jmp t_move_down
tc_C:
    jsr t_count_p0
    jmp t_move_right
tc_D:
    jsr t_count_p0
    jmp t_move_left
tc_E:
    jsr t_count_p0
    jsr t_move_down
    lda #0
    sta t_col
    rts
tc_F:
    jsr t_count_p0
    jsr t_move_up
    lda #0
    sta t_col
    rts
tc_G:
    lda t_vt_p0
    jmp t_abs_col
tc_H:
    lda t_vt_p0
    jsr t_abs_row
    lda t_vt_p1
    jmp t_abs_col
tc_d:
    lda t_vt_p0
    jmp t_abs_row
tc_J:
    lda t_vt_p0
    jmp t_ed
tc_K:
    lda t_vt_p0
    jmp t_el
tc_m:
    jmp t_sgr
tc_P:
    jmp t_dch
tc_at:
    jmp t_ich
tc_X:
    jmp t_ech
tc_L:
    jmp t_il
tc_M:
    jmp t_dl
tc_save:
    lda t_row
    sta t_save_row
    lda t_col
    sta t_save_col
    rts
tc_restore:
    lda t_save_row
    jsr t_set_row           ; clamp to 0..24-t_bar, clears t_wrap
    lda t_save_col
    cmp t_cols
    bcc @c
    lda t_cols
    sec
    sbc #1
@c:
    sta t_col
    lda #0
    sta t_wrap
    rts

t_csi_tab:
    .byte 'A'
    .word tc_A
    .byte 'B'
    .word tc_B
    .byte 'C'
    .word tc_C
    .byte 'D'
    .word tc_D
    .byte 'E'
    .word tc_E
    .byte 'F'
    .word tc_F
    .byte 'G'
    .word tc_G
    .byte 'H'
    .word tc_H
    .byte 'f'
    .word tc_H
    .byte 'd'
    .word tc_d
    .byte 'J'
    .word tc_J
    .byte 'K'
    .word tc_K
    .byte 'm'
    .word tc_m
    .byte 'P'
    .word tc_P
    .byte '@'
    .word tc_at
    .byte 'X'
    .word tc_X
    .byte 'L'
    .word tc_L
    .byte 'M'
    .word tc_M
    .byte 's'
    .word tc_save
    .byte 'u'
    .word tc_restore
    .byte 'c'
    .word tc_c
    .byte 0

; ---------------------------------------------------------------------------
; tc_c: CSI c = Primary Device Attribute request (DA1, ESC [ 0 c / ESC [ c).
; fish 4.x blocks up to 10 s at startup waiting for the reply (and prints a
; warning when none comes); answer ESC [ ? 1 ; 2 c (VT100 with advanced
; video) through kbd_q, which send_keys delivers as CHANNEL_DATA.  Any
; non-zero parameter is ignored.  Lives in CODE (BANK) to keep LOW free.
; ---------------------------------------------------------------------------
.segment "CODE"
tc_c:
    lda t_vt_np
    ora t_vt_p0
    bne @r
    lda kbd_qlen
    cmp #25               ; room for the 7-byte reply (kbd_q is 32 bytes)?
    bcs @r
    ldx kbd_qlen
    ldy #0
@c:
    lda s_da1_reply,y
    sta kbd_q,x
    inx
    iny
    cpy #7
    bne @c
    stx kbd_qlen
@r:
    rts
s_da1_reply: .byte $1B, '[', '?', '1', ';', '2', 'c'

; ---------------------------------------------------------------------------
; t_sgr_ext: extended SGR colour parameters (38 = foreground, 48 =
; background).  Called from t_sgr (TERM_CODE, LOW) with X = index of the
; 38/48 parameter and cz_d = 0 (fg) / 1 (bg).  Consumes ESC [ 38 ; 5 ; N m
; and ESC [ 38 ; 2 ; R ; G ; B m (and the 48 forms) and returns X = the
; last parameter consumed, so t_sgr's loop continues with the next one.
; Malformed or truncated sequences consume the rest of the CSI.
; In the 40-column build the colour is mapped to the C64 palette through
; t_ansi_tab; the 80-column monochrome build has no colour and only
; consumes the parameters.  Lives in CODE (BANK) so LOW stays free.
; ---------------------------------------------------------------------------
t_sgr_ext:
    txa
    cmp t_vt_np
    bcs @skip              ; no mode parameter
    inx
    lda t_vt_p0,x
    cmp #5
    beq @m256
    cmp #2
    beq @mrgb
@skip:
    ldx t_vt_np            ; swallow the rest of the sequence
    rts
@m256:
    txa
    cmp t_vt_np
    bcs @skip              ; index parameter missing
    inx
.ifdef BUILD40
    lda t_vt_p0,x          ; 256-colour index
    tay
    lda t_ansi_tab,y       ; -> C64 colour
    jmp @store
.else
    rts
.endif
@mrgb:
    txa
    clc
    adc #3
    bcs @skip              ; need p[x+1], p[x+2], p[x+3]
    cmp t_vt_np
    beq @rgb_ok
    bcs @skip
@rgb_ok:
.ifdef BUILD40
    inx
    lda t_vt_p0,x
    sta cz_a               ; R
    inx
    lda t_vt_p0,x
    sta cz_b               ; G
    inx
    lda t_vt_p0,x
    sta cz_c               ; B
    txa
    pha                    ; rgb_to_c64 clobbers X: save the param index
    jsr rgb_to_c64         ; -> A = C64 colour
    tay                    ; colour -> Y
    pla
    tax                    ; X = index of the last consumed parameter
    tya                    ; A = colour
@store:
    ldy cz_d
    bne @store_bg
    sta t_fg
    rts
@store_bg:
    sta t_bg
    rts
.else
    inx
    inx
    inx
    rts
.endif

; ---------------------------------------------------------------------------
; t_utf8_3b: continuation bytes of a 3-byte UTF-8 sequence whose lead byte
; was $E2 (U+2000..U+2FFF: arrows, punctuation, symbols).  Called from
; term_putc in state 9 (LOW); the second byte is parked in t_vt_priv, and
; when the third arrives the (byte2, byte3) pair is looked up in
; s_utf8_gt_tab.  Right-pointing prompt arrows print '>' instead of '?',
; any other codepoint prints '?' (as before); a non-continuation byte
; aborts the sequence and prints '?' for it.  Lives in CODE (BANK) so LOW
; stays free; shared by both builds.
; ---------------------------------------------------------------------------
t_utf8_3b:
    pla
    sta cz_a
    and #$C0
    cmp #$80
    bne @abort             ; not a continuation byte
    lda t_vt_priv
    bne @third
    lda cz_a
    sta t_vt_priv          ; second byte; state stays 9
    rts
@third:
    ldy #0
@loop:
    lda s_utf8_gt_tab,y
    beq @nomatch
    cmp t_vt_priv
    bne @next
    lda s_utf8_gt_tab+1,y
    cmp cz_a
    beq @gt
@next:
    iny
    iny
    bne @loop
@nomatch:
@abort:
    lda #0
    sta t_vt_state
    lda #'?'
    jmp t_print_raw
@gt:
    lda #0
    sta t_vt_state
    lda #'>'
    jmp t_print_raw

; (byte2, byte3) of E2 xx yy codepoints mapped to '>', 0-terminated.
s_utf8_gt_tab:
    .byte $80, $BA          ; E2 80 BA  U+203A  ›
    .byte $86, $92          ; E2 86 92  U+2192  →
    .byte $87, $92          ; E2 87 92  U+21D2  ⇒
    .byte $96, $B6          ; E2 96 B6  U+25B6  ▶
    .byte $96, $B8          ; E2 96 B8  U+25B8  ▸
    .byte $9D, $AF          ; E2 9D AF  U+276F  ❯
    .byte $9E, $94          ; E2 9E 94  U+2794  ➔
    .byte $9E, $9C          ; E2 9E 9C  U+279C  ➜
    .byte $9E, $A1          ; E2 9E A1  U+27A1  ➡
    .byte $9E, $A4          ; E2 9E A4  U+27A4  ➤
    .byte $9F, $B6          ; E2 9F B6  U+27F6  ⟶
    .byte $AE, $95          ; E2 AE 95  U+2B95  ⮕
    .byte 0

.ifdef BUILD40
; ---------------------------------------------------------------------------
; rgb_to_c64: truecolor (cz_a = R, cz_b = G, cz_c = B) -> A = C64 colour.
; Quantises to the xterm 256-colour palette (6x6x6 cube, or the 24-step
; grey ramp for pure greys) and looks the result up in t_ansi_tab, so
; ESC [ 38 ; 2 ; R ; G ; B m and ESC [ 38 ; 5 ; N m share one mapping.
; ---------------------------------------------------------------------------
rgb_to_c64:
    lda cz_a
    cmp cz_b
    bne @cube
    cmp cz_c
    bne @cube
    ; --- pure grey: 8 + 10*(i-232) ramp, index 232..255 ---
    sec
    sbc #8
    bcc @grey0             ; 0..7 -> index 232 (black)
    ldx #0
@grey_loop:
    cmp #10
    bcc @grey_done
    sbc #10                ; C = 1 (A >= 10)
    inx
    jmp @grey_loop
@grey_done:
    txa
    clc
    adc #232
    bcc @lookup            ; 232..255
    lda #255               ; overflow (v >= 248): clamp to the last ramp entry
    bcs @lookup            ; C is still set from the adc: skip @grey0
@grey0:
    lda #232               ; v < 8: first ramp entry (maps to black)
@lookup:
    tax
    lda t_ansi_tab,x
    rts
@cube:
    lda cz_a
    jsr t_rgb_level
    tax
    lda s_rgb_mul36,x
    sta t_rgb_tmp
    lda cz_b
    jsr t_rgb_level
    tax
    lda s_rgb_mul6,x
    clc
    adc t_rgb_tmp
    sta t_rgb_tmp
    lda cz_c
    jsr t_rgb_level
    clc
    adc t_rgb_tmp
    clc
    adc #16
    tax
    lda t_ansi_tab,x
    rts

; t_rgb_level: A = 0..255 -> A = 0..5 cube level (0, 95, 135, 175, 215, 255)
t_rgb_level:
    ldx #0
    cmp #48
    bcc @r
    ldx #1
    cmp #115
    bcc @r
    ldx #2
    cmp #155
    bcc @r
    ldx #3
    cmp #195
    bcc @r
    ldx #4
    cmp #235
    bcc @r
    ldx #5
@r:
    txa
    rts

s_rgb_mul36: .byte 0, 36, 72, 108, 144, 180
s_rgb_mul6:  .byte 0, 6, 12, 18, 24, 30

; ANSI/xterm 256-colour index -> C64 palette index (0..15).
;   0-7   ANSI 30-37  : blk red grn yel blu pur cyn lgry
;   8-15  ANSI 90-97  : grey lred lgrn yel lblu pur cyn wht
;                      (90 -> C64 12 grey, readable on black, not 11
;                       dark grey; 93 -> C64 7 yellow, not 8 orange)
;   16-231 6x6x6 cube : nearest C64 colour, distance weighted 3*R^2 +
;                       4*G^2 + 2*B^2 against the Pepto palette
;   232-255 grey ramp : nearest of the neutral set {blk,dgy,gry,lgry,wht}
; t_fg_tab / t_fg_bright (ANSI 30-37 / 90-97 in t_sgr) are entries 0-7
; and 8-15 of this table.
t_ansi_tab:
    .byte  0,  2,  5,  7,  6,  4,  3, 15, 12, 10, 13,  7, 14,  4,  3,  1    ; 0-15
t_fg_tab    = t_ansi_tab
t_fg_bright = t_ansi_tab + 8
    .byte  0,  6,  6,  6,  6,  6,  9, 11,  6,  6, 14, 14,  5,  5,  5,  3    ; 16-31
    .byte  3, 14,  5,  5,  5,  3,  3,  3,  5,  5,  3,  3,  3,  3,  5,  5    ; 32-47
    .byte  3,  3,  3,  3,  9,  6,  6,  6,  4,  4,  8, 12, 12, 14, 14, 14    ; 48-63
    .byte  5,  5, 12,  3,  3,  3,  5,  5,  3,  3,  3,  3,  5, 13, 13,  3    ; 64-79
    .byte  3,  3, 13, 13, 13, 13, 13,  3,  2,  4,  4,  4,  4,  4,  8, 10    ; 80-95
    .byte 12, 14, 14, 14,  5, 10, 15, 15,  3,  3,  5, 13, 15,  3,  3,  3    ; 96-111
    .byte  7, 13, 13, 13,  3,  3, 13, 13, 13, 13, 13, 13,  2,  4,  4,  4    ; 112-127
    .byte  4,  4,  8, 10, 10, 14, 14, 14, 10, 10, 15, 15, 15, 15,  7,  7    ; 128-143
    .byte  7, 15, 15,  3,  7,  7, 13, 13, 13,  1,  7, 13, 13, 13,  1,  1    ; 144-159
    .byte  2,  4,  4,  4,  4,  4, 10, 10, 10, 15, 15, 14, 10, 10, 15, 15    ; 160-175
    .byte 15, 15,  7,  7,  7,  7, 15,  1,  7,  7,  7,  7,  1,  1,  7,  7    ; 176-191
    .byte  7,  1,  1,  1,  2, 10,  4,  4,  4,  4, 10, 10, 10, 10, 15, 15    ; 192-207
    .byte 10,  7,  7, 15, 15, 15,  7,  7,  7,  7,  1,  1,  7,  7,  7,  1    ; 208-223
    .byte  1,  1,  7,  7,  1,  1,  1,  1,  0,  0,  0, 11, 11, 11, 11, 11    ; 224-239
    .byte 11, 12, 12, 12, 12, 15, 15, 15, 15, 15, 15, 15,  1,  1,  1,  1    ; 240-255
.endif ; BUILD40

.segment "TERM_CODE"

; ---------------------------------------------------------------------------
; printing
; ---------------------------------------------------------------------------
; t_put_cell: store glyph in A at cursor and advance (deferred wrap)
t_put_cell:
    sta t_ch
    jsr t_index
    lda t_ch
    jsr t_store_cell
    lda t_col
    clc
    adc #1
    cmp t_cols
    bcc @set
    lda t_cols
    sec
    sbc #1
    sta t_col
    lda #1
    sta t_wrap
    rts
@set:
    sta t_col
    rts

; t_print: A = printable byte (DEC charset translation applied if active)
t_print:
    ldx #1
    bne t_emit
; t_print_raw: A = glyph index (no charset translation)
t_print_raw:
    ldx #0
t_emit:
    stx t_tmp
    sta t_ch
    lda t_tmp
    beq @wrap
    lda t_charset
    beq @wrap
    lda t_ch
    cmp #$60
    bcc @wrap
    cmp #$80
    bcs @wrap
    clc
    adc #$20
    sta t_ch
@wrap:
    lda t_wrap
    beq @go
    lda #0
    sta t_wrap
    sta t_col
    jsr t_lf
@go:
    lda t_ch
    jmp t_put_cell

; ---------------------------------------------------------------------------
; term_putc: A = byte
; ---------------------------------------------------------------------------
term_putc:
    pha
    lda t_vt_state
    beq @j_ground
    cmp #1
    beq @j_esc
    cmp #2
    beq @j_csi
    cmp #3
    beq @j_osc
    cmp #4
    beq @j_skip1
    cmp #5
    beq @j_charset
    cmp #7
    beq @j_utf8b
    cmp #9
    beq @j_u3
    ; state 8: skip continuation bytes
    pla
    dec t_vt_priv
    bne @r
    lda #0
    sta t_vt_state
@r: rts
@j_ground:  jmp @ground
@j_esc:     jmp @esc
@j_csi:     jmp @csi
@j_osc:     jmp @osc
@j_skip1:   jmp @skip1
@j_charset: jmp @charset
@j_utf8b:   jmp @utf8b
@j_u3:      jmp t_utf8_3b

@skip1:
    pla
    lda #0
    sta t_vt_state
    rts

@osc:
    pla
    cmp #$07
    beq @osc_end
    cmp #$1B
    bne @r
    lda #4
    sta t_vt_state
    rts
@osc_end:
    lda #0
    sta t_vt_state
    rts

@charset:
    pla
    ldx #0
    cmp #'0'
    bne @cs_set
    ldx #1
@cs_set:
    stx t_charset
    lda #0
    sta t_vt_state
    rts

@utf8b:
    pla
    sta cz_a
    lda #0
    sta t_vt_state
    lda cz_a
    and #$C0
    cmp #$80
    beq @u_ok
    rts
@u_ok:
    lda cz_a
    and #$3F
    sta cz_b
    lda t_vt_priv
    asl a
    asl a
    asl a
    asl a
    asl a
    asl a
    ora cz_b
    cmp #$BB
    beq @u_gt          ; U+00BB RIGHT-POINTING DOUBLE ANGLE QUOTATION MARK (»)
    cmp #$A0
    bcs @u_raw
    cmp #$91
    beq @u_sq
    cmp #$92
    beq @u_sq
    cmp #$93
    beq @u_dq
    cmp #$94
    beq @u_dq
    cmp #$96
    beq @u_dash
    cmp #$97
    beq @u_dash
    lda #'?'
    jmp t_print_raw
@u_sq:
    lda #$27
    jmp t_print_raw
@u_dq:
    lda #$22
    jmp t_print_raw
@u_dash:
    lda #$2D
    jmp t_print_raw
@u_gt:
    lda #'>'
    jmp t_print_raw
@u_raw:
    lda #'?'
    jmp t_print_raw

; --- ESC state ---
@esc:
    pla
    cmp #'['
    beq @csi_start
    cmp #']'
    beq @osc_start
    cmp #'P'
    beq @osc_start        ; DCS (ESC P ... ESC \): skip like OSC
    cmp #'('
    beq @cs_sel
    cmp #')'
    beq @cs_skip
    cmp #'7'
    beq @esc_save
    cmp #'8'
    beq @esc_restore
    cmp #'D'
    beq @esc_ind
    cmp #'E'
    beq @esc_nel
    cmp #'M'
    beq @esc_ri
    cmp #'c'
    beq @esc_ris
@esc_end:
    lda #0
    sta t_vt_state
    rts
@cs_sel:
    lda #5
    sta t_vt_state
    rts
@cs_skip:
    lda #4
    sta t_vt_state
    rts
@osc_start:
    lda #3
    sta t_vt_state
    rts
@esc_save:
    lda t_row
    sta t_save_row
    lda t_col
    sta t_save_col
    jmp @esc_end
@esc_restore:
    jsr tc_restore
    jmp @esc_end
@esc_ind:
    jsr t_lf
    jmp @esc_end
@esc_nel:
    lda #0
    sta t_col
    jsr t_lf
    jmp @esc_end
@esc_ri:
    lda t_row
    beq @ri_top
    dec t_row
    jmp @esc_end
@ri_top:
    jsr t_scroll_down
    jmp @esc_end
@esc_ris:
    jsr t_soft_clear        ; RIS keeps the session command bar (t_bar)
    jmp @esc_end

; --- CSI state ---
@csi_start:
    lda #2
    sta t_vt_state
    lda #0
    sta t_vt_np
    sta t_vt_priv         ; bit0 = '?' private, bit7 = parameter overflow
    ldx #7
@csi_clr:
    sta t_vt_p0,x
    dex
    bpl @csi_clr
    rts

@csi:
    pla
    cmp #';'              ; parameter separator ($3B: checked before the
    beq @csi_semi         ; '0'..'9' range test, which would send it to
    cmp #'?'              ; @csi_high and drop it - that bug concatenated
    beq @csi_priv         ; every multi-parameter CSI into p0 (ESC[1;33m
    cmp #'0'              ; became 200 -> ignored, so eza's bold colours
    bcc @csi_low          ; never applied)
    cmp #'9'+1
    bcs @csi_high
    ; digit: p = p*10 + digit, saturating at 255 (truecolor R/G/B).
    ; Once a 9th parameter has been seen (t_vt_priv bit 7) every further
    ; digit is swallowed instead of merging into p7.
    bit t_vt_priv
    bmi @csi_ovf
    sec
    sbc #'0'
    sta t_tmp
    ldx t_vt_np
    lda t_vt_p0,x
    cmp #26
    bcs @csi_cap          ; 10*p would overflow
    sta cz_b
    asl a
    sta cz_c              ; 2p
    lda cz_b
    asl a
    asl a
    asl a                 ; 8p
    clc
    adc cz_c              ; 10p (<= 250)
    adc t_tmp             ; + digit; carry => > 255
    bcs @csi_cap
    sta t_vt_p0,x
    rts
@csi_cap:
    lda #255
    sta t_vt_p0,x
    rts
@csi_priv:
    lda t_vt_priv
    ora #1                ; '?' private marker (keep the overflow bit)
    sta t_vt_priv
    rts
@csi_ovf:
    ; digit of a 9th or later parameter: discard
    rts
@csi_low:
    ; other intermediates / control bytes ignored
    rts
@csi_semi:
    ldx t_vt_np
    cpx #7                ; up to 8 parameters (p0..p7)
    bcs @csi_semi_x
    inx
    stx t_vt_np
    rts
@csi_semi_x:
    ; 9th and later parameters: mark overflow so their digits are dropped
    ; (they used to be appended to p7, e.g. ESC[1;1;1;1;1;1;1;3;1m made
    ; p7 = 31 = red instead of leaving p7 = 3 and ignoring the 9th)
    lda t_vt_priv
    ora #$80
    sta t_vt_priv
    rts
@csi_high:
    cmp #$40
    bcc @csi_keep         ; $3A-$3F: private parameter bytes, keep parsing
    cmp #$7F
    bcs @csi_ign
    ; final byte: look up handler
    sta t_ch
    ldx #0
@csi_scan:
    lda t_csi_tab,x
    beq @csi_ign
    cmp t_ch
    beq @csi_found
    inx
    inx
    inx
    jmp @csi_scan
@csi_found:
    lda t_vt_priv
    and #1
    bne @csi_ign          ; ESC [ ? ... : not supported, ignore
    lda t_csi_tab+1,x
    sta cz_p0
    lda t_csi_tab+2,x
    sta cz_p0+1
    lda #0
    sta t_vt_state
    jmp (cz_p0)
@csi_ign:
    lda #0
    sta t_vt_state
@csi_keep:
    rts

; --- ground state ---
@ground:
    pla
    cmp #$20
    bcc @ctrl
    cmp #$7F
    beq @drop
    bcs @high
    jmp t_print
@drop:
    rts
@high:
    cmp #$C2
    bcc @latin1
    cmp #$C4
    bcc @u2lead
    cmp #$E2
    beq @u3lead        ; E2 xx yy (U+2000..U+2FFF): decoded by t_utf8_3b
    cmp #$E0
    bcc @u_skip1
    cmp #$F0
    bcc @u_skip2
    lda #3
    sta t_vt_priv
    lda #8
    sta t_vt_state
    rts
@u2lead:
    and #$03
    sta t_vt_priv
    lda #7
    sta t_vt_state
    rts
@u3lead:
    lda #0             ; 0 = second byte not seen yet
    sta t_vt_priv
    lda #9
    sta t_vt_state
    rts
@u_skip1:
    lda #1
    sta t_vt_priv
    lda #8
    sta t_vt_state
    lda #'?'
    jmp t_print_raw
@u_skip2:
    lda #2
    sta t_vt_priv
    lda #8
    sta t_vt_state
    lda #'?'
    jmp t_print_raw
@latin1:
    cmp #$A0
    bcc @drop
    lda #'?'
    jmp t_print_raw

@ctrl:
    cmp #$1B
    beq @ctrl_esc
    cmp #$0D
    beq @ctrl_cr
    cmp #$0A
    beq @ctrl_lf
    cmp #$08
    beq @ctrl_bs
    cmp #$09
    beq @ctrl_tab
    cmp #$0E
    beq @ctrl_so
    cmp #$0F
    beq @ctrl_si
    cmp #$0B
    beq @ctrl_lf
    cmp #$0C
    beq @ctrl_lf
    rts
@ctrl_esc:
    lda #1
    sta t_vt_state
    rts
@ctrl_cr:
    lda #0
    sta t_col
    sta t_wrap
    rts
@ctrl_lf:
    lda #0
    sta t_wrap
    jmp t_lf
@ctrl_bs:
    lda #0
    sta t_wrap
    lda t_col
    beq @bs_done
    dec t_col
@bs_done:
    rts
@ctrl_tab:
    lda #0
    sta t_wrap
    lda t_col
    clc
    adc #8
    and #$F8
    cmp t_cols
    bcc @tab_ok
    lda t_cols
    sec
    sbc #1
@tab_ok:
    sta t_col
    rts
@ctrl_so:
    lda #1
    sta t_charset
    rts
@ctrl_si:
    lda #0
    sta t_charset
    rts

; ---------------------------------------------------------------------------
; public helpers
; ---------------------------------------------------------------------------
; term_feed_buf: feed t_inlen bytes at (t_inp)
term_feed_buf:
    ; cz_p2 is the source pointer: it is contiguous ($38/$39) and terminal.s
    ; never uses it elsewhere, so term_putc/t_scroll cannot clobber it.
    lda t_inp
    sta cz_p2
    lda t_inp+1
    sta cz_p2+1
    lda t_inlen
    ora t_inlen+1
    beq @done
@loop:
    ldy #0
    lda (cz_p2),y
    jsr term_putc
    inc cz_p2
    bne @nc
    inc cz_p2+1
@nc:
    lda t_inlen
    bne @d1
    dec t_inlen+1
@d1:
    dec t_inlen
    lda t_inlen
    ora t_inlen+1
    bne @loop
@done:
    rts

; t_puts: print NUL-terminated string at (t_pp)
t_puts:
    lda t_pp
    sta cz_p2
    lda t_pp+1
    sta cz_p2+1
@loop:
    ldy #0
    lda (cz_p2),y
    beq @done
    inc cz_p2
    bne @nc
    inc cz_p2+1
@nc:
    jsr term_putc
    jmp @loop
@done:
    rts

; term_clear_home: erase screen, home cursor, default SGR
; Also resets the escape-sequence parser: the screen may be cleared while the
; parser is part-way through a CSI/ESC/OSC sequence (e.g. the session is
; interrupted mid-redraw), and otherwise the next text printed would be
; swallowed as the tail of that sequence (the classic "Disconnected." losing
; its first letter to a stray CSI 'D').
term_clear_home:
    lda #0
    sta t_bar              ; non-session screens use all 25 grid rows
    ; falls through to t_soft_clear

t_soft_clear:
    lda #0
    sta t_attr
    sta t_bg
    sta t_charset
    sta t_vt_state         ; drop any partial ESC/CSI/OSC sequence
    lda #15
    sta t_fg
    jmp t_clear            ; also clears t_row/t_col/t_wrap

; term_init: A = columns (40 or 80)
term_init:
    sta t_cols
    lda #0
    sta t_bar
    sta t_row
    sta t_col
    sta t_attr
    sta t_charset
    sta t_vt_state
    sta t_wrap
    sta t_save_row
    sta t_save_col
    sta t_vt_np
    sta t_vt_priv
    lda #15
    sta t_fg
    lda #0
    sta t_bg
    jsr t_clear
    rts

; ---------------------------------------------------------------------------
; term_session_bar: draw the session command bar in grid row 0 (reverse
; video, padded to the full screen width) and reserve that row: t_bar = 1,
; so terminal rows 0..23 map to grid rows 1..24 and scrolling/erasing/CSI
; cursor positioning never touch the bar.  The cursor homes to terminal
; row 0 (grid row 1).  Called once when the interactive session starts;
; term_clear_home (t_bar = 0) restores the full 25-row screen afterwards.
; ---------------------------------------------------------------------------
.segment "TERM_CODE"
term_session_bar:
    lda #0
    sta t_row
    sta t_col
    sta t_wrap
    lda #<s_sess_bar
    sta t_pp
    lda #>s_sess_bar
    sta t_pp+1
    jsr t_puts            ; ESC [ 7 m + command text
@pad:
    lda t_wrap            ; t_wrap is set when the last column is filled
    bne @done
    lda #' '
    jsr term_putc
    jmp @pad
@done:
    lda #<s_sgr0
    sta t_pp
    lda #>s_sgr0
    sta t_pp+1
    jsr t_puts
    lda #1
    sta t_bar             ; reserve grid row 0 for the bar
    lda #0
    sta t_row
    sta t_col
    sta t_wrap
    rts

s_sess_bar:
    .byte $1B, "[7m"
s_sess_txt:                    ; bar text without the reverse-video prefix
                       ; (scrollback.s rewrites row 0 from this string)
.ifdef BUILD40
    ; 39 printed columns max in this build (the 40th column sets t_wrap)
    .byte "C=+RUN/STOP quit  C=+CRSR scroll"
.else
    .byte "C=+RUN/STOP quit  C=+CRSR scroll  SHIFT+HOME clear"
.endif
    .byte 0
s_sgr0:
    .byte $1B, "[0m", 0
