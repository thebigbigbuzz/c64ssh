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
; VT100 subset: CR LF BS TAB BEL FF SO SI, ESC ( B / ESC ( 0 (DEC
; graphics), ESC 7/8/8/ D/E/M/c, CSI A B C D E F G d H f J K m P @ X s u.
; UTF-8 input is decoded for Latin-1 / common punctuation (2-byte); longer
; sequences are skipped.  OSC strings are ignored up to BEL/ST; DCS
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
.import t_vt_priv, t_wrap, t_save_row, t_save_col, t_dirty
.importzp cz_a, cz_b, cz_c, cz_d, cz_e, cz_f, cz_p0, cz_p1, cz_p2

.export term_init, term_feed_buf, term_putc, t_puts, term_clear_home
.export t_pp, t_inp, t_inlen

.segment "APP"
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

.segment "TERM_CODE"

; ---------------------------------------------------------------------------
; small helpers
; ---------------------------------------------------------------------------

; t_total: cz_d:cz_c = 25 * t_cols (1000 or 2000)
t_total:
    lda #<1000
    sta cz_c
    lda #>1000
    sta cz_d
    lda t_cols
    cmp #80
    bne @r
    lda #<2000
    sta cz_c
    lda #>2000
    sta cz_d
@r: rts

; t_index: t_row/t_col -> t_idx (row * t_cols + col)
t_index:
    lda t_cols
    cmp #80
    beq @w80
    ; 40 cols: row*32 + row*8
    lda t_row
    lsr a
    lsr a
    lsr a
    sta t_idx+1              ; row>>3
    lda t_row
    asl a
    asl a
    asl a
    asl a
    asl a
    sta t_idx                ; (row<<5) & $FF
    lda t_row
    asl a
    asl a
    asl a
    clc
    adc t_idx
    sta t_idx
    lda t_idx+1
    adc #0
    sta t_idx+1
    lda t_row
    lsr a
    lsr a
    lsr a
    lsr a
    lsr a
    clc
    adc t_idx+1
    sta t_idx+1
    jmp @addcol
@w80:
    ; 80 cols: row*64 + row*16
    lda t_row
    lsr a
    lsr a
    sta t_idx+1              ; row>>2
    lda t_row
    asl a
    asl a
    asl a
    asl a
    asl a
    asl a
    sta t_idx                ; (row<<6) & $FF
    lda t_row
    asl a
    asl a
    asl a
    asl a
    clc
    adc t_idx
    sta t_idx
    lda t_idx+1
    adc #0
    sta t_idx+1
    lda t_row
    lsr a
    lsr a
    lsr a
    lsr a
    clc
    adc t_idx+1
    sta t_idx+1
@addcol:
    lda t_idx
    clc
    adc t_col
    sta t_idx
    lda t_idx+1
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
    lda t_cols
    cmp #40
    bne @done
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
@done:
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
    lda t_cols
    cmp #40
    bne @no_col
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
@no_col:
    lda t_row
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
    lda t_cols
    cmp #40
    bne @done
    lda #<term_color
    ldx #>term_color
    jsr t_ptr_src
    lda #<term_color
    ldx #>term_color
    jsr t_ptr_dst
    ldy #0
    lda (cz_p0),y
    sta (cz_p1),y
@done:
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

; t_clear_no_home: erase all cells, mark all dirty (cursor untouched)
t_clear_no_home:
    lda #0
    sta t_idx
    sta t_idx+1
    jsr t_total
    jsr t_fill_run
    jmp t_mark_all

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
; t_move_up_one: copy cz_d:cz_c bytes from (cz_p0 + t_cols) to (cz_p0)
t_move_up_one:
    lda cz_p0
    clc
    adc t_cols
    sta cz_p1
    lda cz_p0+1
    adc #0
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

; t_scroll_up: scroll whole screen up one line, clear bottom line
t_scroll_up:
    lda #<960
    sta cz_c
    lda #>960
    sta cz_d
    lda t_cols
    cmp #40
    beq @cnt
    lda #<1920
    sta cz_c
    lda #>1920
    sta cz_d
@cnt:
    lda #<term_chars
    sta cz_p0
    lda #>term_chars
    sta cz_p0+1
    jsr t_move_up_one
    lda #<term_attr
    sta cz_p0
    lda #>term_attr
    sta cz_p0+1
    jsr t_move_up_one
    lda t_cols
    cmp #40
    bne @blank
    lda #<term_color
    sta cz_p0
    lda #>term_color
    sta cz_p0+1
    jsr t_move_up_one
@blank:
    ; clear last row
    lda t_cols
    cmp #40
    beq @last40
    lda #<1920
    sta t_idx
    lda #>1920
    sta t_idx+1
    jmp @fill
@last40:
    lda #<960
    sta t_idx
    lda #>960
    sta t_idx+1
@fill:
    lda t_cols
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp t_mark_all

; t_scroll_down: scroll whole screen down one line, clear top line
t_scroll_down:
    lda #<960
    sta cz_c
    lda #>960
    sta cz_d
    lda t_cols
    cmp #40
    beq @cnt
    lda #<1920
    sta cz_c
    lda #>1920
    sta cz_d
@cnt:
    lda #<term_chars
    sta cz_p0
    lda #>term_chars
    sta cz_p0+1
    jsr t_copy_back
    lda #<term_attr
    sta cz_p0
    lda #>term_attr
    sta cz_p0+1
    jsr t_copy_back
    lda t_cols
    cmp #40
    bne @blank
    lda #<term_color
    sta cz_p0
    lda #>term_color
    sta cz_p0+1
    jsr t_copy_back
@blank:
    lda #0
    sta t_idx
    sta t_idx+1
    lda t_cols
    sta cz_c
    lda #0
    sta cz_d
    jsr t_fill_run
    jmp t_mark_all

; t_copy_back: move cz_d:cz_c bytes from cz_p0 to cz_p0+t_cols (backwards)
t_copy_back:
    ; src_end = base + count - 1 ; dst_end = src_end + t_cols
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
    ; dst = src + t_cols
    lda cz_p1
    sta cz_p0
    lda cz_p1+1
    sta cz_p0+1
    clc
    lda cz_p0
    adc t_cols
    sta cz_p0
    lda cz_p0+1
    adc #0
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

; t_lf: line feed with scroll at bottom
t_lf:
    lda #0
    sta t_wrap
    lda t_row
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
    cmp #25
    bcc @ok
    lda #24
@ok:
    sta t_row
    lda #0
    sta t_wrap
    rts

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

; A = 1-based row parameter -> t_row clamped 0..24 (0 -> 0)
t_abs_row:
    beq @zero
    sec
    sbc #1
    cmp #25
    bcc @ok
    lda #24
@ok:
    sta t_row
    lda #0
    sta t_wrap
    rts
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
    jsr t_fill_run
    jmp t_mark_all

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
    lda t_row
    jmp t_mark_row

; DCH: delete N characters at cursor (shift line left)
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
    ; blank n cells at (cursor + count)
    lda t_idx
    clc
    adc t_iter
    sta t_idx
    lda t_idx+1
    adc t_iter+1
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
    lda t_row
    jmp t_mark_row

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
    lda t_row
    jmp t_mark_row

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
    lda t_row
    jmp t_mark_row

; ---------------------------------------------------------------------------
; SGR (CSI m)
; ---------------------------------------------------------------------------
t_fg_tab:
    .byte 0, 2, 5, 7, 6, 4, 3, 15
t_fg_bright:
    .byte 11, 10, 13, 8, 14, 4, 3, 1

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
    cmp #39
    beq @j_fg_def
    cmp #40
    bcc @j_next
    cmp #48
    bcc @j_bg_n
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
tc_save:
    lda t_row
    sta t_save_row
    lda t_col
    sta t_save_col
    rts
tc_restore:
    lda t_save_row
    cmp #25
    bcc @r
    lda #24
@r:
    sta t_row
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
    jsr term_clear_home
    jmp @esc_end

; --- CSI state ---
@csi_start:
    lda #2
    sta t_vt_state
    lda #0
    sta t_vt_np
    sta t_vt_priv
    sta t_vt_p0
    sta t_vt_p1
    sta t_vt_p2
    sta t_vt_p3
    rts

@csi:
    pla
    cmp #'?'
    beq @csi_priv
    cmp #'0'
    bcc @csi_low
    cmp #'9'+1
    bcs @csi_high
    ; digit
    sec
    sbc #'0'
    sta t_tmp
    ldx t_vt_np
    lda t_vt_p0,x
    cmp #20
    bcs @csi_cap
    sta cz_b
    asl a
    sta cz_c
    lda cz_b
    asl a
    asl a
    asl a
    clc
    adc cz_c
    clc
    adc t_tmp
    cmp #200
    bcc @csi_st
@csi_cap:
    lda #200
@csi_st:
    ldx t_vt_np
    sta t_vt_p0,x
    rts
@csi_priv:
    lda #1
    sta t_vt_priv
    rts
@csi_low:
    cmp #';'
    beq @csi_semi
    ; other intermediates / control bytes ignored
    rts
@csi_semi:
    ldx t_vt_np
    cpx #3
    bcs @csi_semi_x
    inx
    stx t_vt_np
@csi_semi_x:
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
