; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; render.s - VIC-II hires bitmap terminal renderer (40x25 colour / 80x25 mono)
;
; The client is built as two separate PRGs so each carries only the renderer,
; font and state it needs (see the Makefile -D BUILD40 / -D BUILD80):
;   BUILD40  only the 40-column colour renderer (8x8 font, per-cell colour)
;   BUILD80  only the 80-column monochrome renderer (4x8 font, theme)
;
; VIC bank 0: screen matrix $0400, bitmap $2000, screen byte = (fg<<4)|bg.
; The hires bitmap is stored the way a VIC-II fetches a character cell: the
; eight pixel-row bytes of one cell are CONTIGUOUS, so glyph row py of
; cell (row, col) is at BITMAP + row*320 + col*8 + py (r_blit8) - the same
; char-major addressing the VIC uses for character modes.  (A 40-byte per
; pixel-row layout looks tidier in a memory dump but every glyph comes out
; scrambled on real hardware.)
; Dirty rows (t_dirty bit mask) are redrawn on demand; the cursor cell is
; drawn reversed (bit0 of the cell attribute toggled).  The renderer tracks
; the last drawn cursor position and marks old/new cursor rows dirty by
; itself, so callers only need to mark rows whose contents changed.
;
; 40-col: 8x8 glyphs from the 128-glyph client font (0x20-0x9F); bold
;         thickens pixels (v | v>>1), underline sets row 7, reverse swaps
;         the colour nibbles.
; 80-col: 4x8 glyphs packed two rows per byte; two characters share each
;         8-pixel colour cell; the screen matrix is one theme byte.
;         Nibbles go through r_xtab (identity/reverse/bold/bold+reverse).
;
; Public entry points:
;   render_init               once at boot (VIC config, clear bitmap, xtab)
;   render_profile            A = 0 40-col colour, 1 80 green, 2 80 amber,
;                                 3 80 white
;   render_dirty              redraw dirty rows
;
; ZP usage (see client_zp.s): cz_p0 = screen matrix cursor, cz_p1 = bitmap
; cursor, cz_p2 = cell array / font pointer, cz_q = 80-col expand destination,
; cz_e/cz_f = 16-bit cell index, cz_a/cz_b/cz_c/cz_d = scratch.
; ===========================================================================

.import term_chars, term_attr, term_color
.import t_cols, t_row, t_col, t_dirty, t_profile, t_theme, t_bar
.import term_init
.import kbd_scan
.importzp cz_a, cz_b, cz_c, cz_d, cz_e, cz_f
.importzp cz_p0, cz_p1, cz_p2, cz_q

.export render_init, render_profile, render_dirty

SCREEN     = $0400
BITMAP     = $2000

VIC_BORDER = $D020
VIC_BG     = $D021
VIC_D011   = $D011
VIC_D015   = $D015
VIC_D016   = $D016
VIC_D018   = $D018
VIC_DD00   = $DD00

ATTR_REV   = 1
ATTR_BOLD  = 2
ATTR_UNDER = 4

.segment "BSS_APP"
r_base:  .res 2
r_row:   .res 1
r_col:   .res 1
r_attr:  .res 1
r_crow:  .res 1
r_ccol:  .res 1
r_trow:  .res 1         ; cursor grid row = t_row + t_bar
r_buf:   .res 8
.ifndef BUILD40
r_nib:   .res 8
r_xtab:  .res 64
.endif

.segment "CODE"

; ---------------------------------------------------------------------------
; render_init: VIC bank 0 hires bitmap, display off, zero bitmap, build xtab
; ---------------------------------------------------------------------------
render_init:
    lda VIC_DD00
    and #$FC
    ora #$03
    sta VIC_DD00
    lda #$0B              ; bitmap, display off, 25 rows, yscroll 3
    sta VIC_D011
    lda #$08              ; 40 columns, hires bitmap, xscroll 0
    sta VIC_D016
    lda #$18              ; screen $0400, bitmap $2000
    sta VIC_D018
    lda #0
    sta VIC_D015
    sta VIC_BORDER
    sta VIC_BG
    ; clear bitmap ($2000-$3F3F = 8000 bytes)
    lda #<BITMAP
    sta cz_p0
    lda #>BITMAP
    sta cz_p0+1
    lda #0
    ldy #0
    ldx #31
@p:
    sta (cz_p0),y
    iny
    bne @p
    inc cz_p0+1
    dex
    bne @p
    ldy #0
    ldx #64
@t:
    sta (cz_p0),y
    iny
    dex
    bne @t
.ifndef BUILD40
    ; xtab: 0 identity, 1 reverse (n^$0F), 2 bold (n|n>>1), 3 bold(reverse)
    ldx #0
@xt:
    txa
    sta r_xtab,x
    eor #$0F
    sta r_xtab+16,x
    txa
    sta cz_b
    lsr a
    ora cz_b
    sta r_xtab+32,x
    lda r_xtab+16,x
    sta cz_b
    lsr a
    ora cz_b
    sta r_xtab+48,x
    inx
    cpx #16
    bne @xt
.endif
    lda #$FF
    sta r_crow
    sta r_ccol
    lda #0
    sta t_theme
    rts

; ---------------------------------------------------------------------------
; render_profile: A = profile 0..3
; ---------------------------------------------------------------------------
render_profile:
.ifdef BUILD40
    ; 40-column colour build: the only profile (A is ignored)
    lda #0
    sta t_profile
    sta t_theme
    lda #$0B
    sta VIC_D011          ; display off while switching
    lda #40
    jsr term_init
    lda #$F0              ; fg 15, bg 0
.else
    sta t_profile
    lda #$0B
    sta VIC_D011          ; display off while switching
    ; 80-column profiles: theme byte (1 green $D0, 2 amber $70, 3 white $F0)
    ldx #$D0
    lda t_profile
    cmp #2
    bne @chk3
    ldx #$70
    jmp @theme
@chk3:
    cmp #3
    bne @theme
    ldx #$F0
@theme:
    stx t_theme
    lda #80
    jsr term_init
    lda t_theme
.endif
@fill:
    sta cz_a
    lda #<SCREEN
    sta cz_p0
    lda #>SCREEN
    sta cz_p0+1
    lda #4
    sta cz_b
@fl:
    ldy #0
    lda cz_a
@p2:
    sta (cz_p0),y
    iny
    bne @p2
    inc cz_p0+1
    dec cz_b
    bne @fl
    lda #$FF
    sta r_crow
    sta r_ccol
    lda #$3B              ; display on
    sta VIC_D011
    rts

; ---------------------------------------------------------------------------
; dirty helpers
; ---------------------------------------------------------------------------
r_bitmask:
    .byte $01, $02, $04, $08, $10, $20, $40, $80

; r_is_dirty: A = row; Z=1 if the row's dirty bit is set
r_is_dirty:
    sta cz_a
    and #7
    tay
    lda r_bitmask,y
    sta cz_b
    lda cz_a
    lsr a
    lsr a
    lsr a
    tay
    lda t_dirty,y
    and cz_b
    rts

; r_clear_row: A = row; clear its dirty bit
r_clear_row:
    sta cz_a
    and #7
    tay
    lda r_bitmask,y
    eor #$FF
    sta cz_b
    lda cz_a
    lsr a
    lsr a
    lsr a
    tay
    lda t_dirty,y
    and cz_b
    sta t_dirty,y
    rts

; r_mark_row: A = row; set its dirty bit (used for cursor rows)
r_mark_row:
    sta cz_a
    and #7
    tay
    lda r_bitmask,y
    sta cz_b
    lda cz_a
    lsr a
    lsr a
    lsr a
    tay
    lda t_dirty,y
    ora cz_b
    sta t_dirty,y
    rts

; ---------------------------------------------------------------------------
; render_dirty
; ---------------------------------------------------------------------------
render_dirty:
    ; cursor moved since last render? mark old and new rows
    lda t_row
    clc
    adc t_bar             ; grid row of the cursor (t_bar = command bar row)
    sta r_trow
    cmp r_crow
    bne @cm
    lda t_col
    cmp r_ccol
    beq @cdone
@cm:
    lda r_crow
    cmp #25
    bcs @noold
    jsr r_mark_row
@noold:
    lda r_trow
    jsr r_mark_row
    lda r_trow
    sta r_crow
    lda t_col
    sta r_ccol
@cdone:
    lda #0
    sta r_row
@rowloop:
    ; Sample the keyboard once per row: an 80-column row redraw plus packet
    ; decryption can take longer than a key press, and session_loop only
    ; scans after render_dirty returns.  kbd_scan only queues bytes (and
    ; latches C= + RUN/STOP), so keys pressed during a long redraw (or a
    ; full-screen repaint) are not lost.
    jsr kbd_scan
    lda r_row
    jsr r_is_dirty
    beq @nextrow
    lda r_row
    jsr r_clear_row
    lda r_row
    jsr r_draw_row
@nextrow:
    inc r_row
    lda r_row
    cmp #25
    bne @rowloop
    rts

; ---------------------------------------------------------------------------
; r_row_base: compute row base cell index (r_base), screen matrix pointer
; (cz_p0 = $0400 + row*40) and bitmap pointer (cz_p1 = $2000 + row*320).
; ---------------------------------------------------------------------------
r_row_base:
    ; row*40 -> cz_c(hi):cz_d(lo)
    lda r_row
    lsr a
    lsr a
    lsr a
    sta cz_c              ; row>>3
    lda r_row
    lsr a
    lsr a
    lsr a
    lsr a
    lsr a
    clc
    adc cz_c
    sta cz_c
    lda r_row
    asl a
    asl a
    asl a
    asl a
    asl a
    sta cz_d
    lda r_row
    asl a
    asl a
    asl a
    clc
    adc cz_d
    sta cz_d
    lda cz_c
    adc #0
    sta cz_c
    ; screen pointer
    lda cz_d
    clc
    adc #<SCREEN
    sta cz_p0
    lda cz_c
    adc #>SCREEN
    sta cz_p0+1
    ; cell base: row*40 (40-col build) or row*80 (80-col build)
    lda cz_d
    sta r_base
    lda cz_c
    sta r_base+1
.ifndef BUILD40
    lda r_base
    asl a
    sta r_base
    lda r_base+1
    rol a
    sta r_base+1
.endif
    ; bitmap = BITMAP + row*320 ; low = (row<<6)&$FF, high = $20+row+row>>2
    lda r_row
    asl a
    asl a
    asl a
    asl a
    asl a
    asl a
    sta cz_p1
    lda r_row
    lsr a
    lsr a
    sta cz_c
    lda r_row
    clc
    adc cz_c
    clc
    adc #>BITMAP
    sta cz_p1+1
    rts

; r_draw_row: A = row
r_draw_row:
    sta r_row
    jsr r_row_base
.ifdef BUILD40
    jmp r_draw40
.else
    jmp r_draw80
.endif

.ifdef BUILD40
; ---------------------------------------------------------------------------
; r_expand40: A = glyph index (0x20..0x9F), r_attr = attributes
;   -> r_buf[0..7] 8 bitmap bytes, bold/underline applied
; ---------------------------------------------------------------------------
r_expand40:
    sec
    sbc #$20
    bcs @ok
    lda #$7F
@ok:
    cmp #128
    bcc @in
    lda #$7F
@in:
    sta cz_b
    lda #0
    sta cz_p2+1
    lda cz_b
    asl a
    rol cz_p2+1
    asl a
    rol cz_p2+1
    asl a
    rol cz_p2+1
    sta cz_p2
    lda cz_p2
    clc
    adc #<font8
    sta cz_p2
    lda cz_p2+1
    adc #>font8
    sta cz_p2+1
    ldy #0
@l:
    lda (cz_p2),y
    sta cz_c
    lda r_attr
    and #ATTR_BOLD
    beq @nb
    lda cz_c
    lsr a
    ora cz_c
    sta cz_c
@nb:
    cpy #7
    bne @nu
    lda r_attr
    and #ATTR_UNDER
    beq @nu
    lda #$FF
    sta cz_c
@nu:
    lda cz_c
    sta r_buf,y
    iny
    cpy #8
    bne @l
    rts

; ---------------------------------------------------------------------------
; r_draw40: render one 40-column row
; ---------------------------------------------------------------------------
r_draw40:
    lda #0
    sta r_col
@loop:
    ; index = r_base + r_col -> cz_f:cz_e
    lda r_col
    clc
    adc r_base
    sta cz_e
    lda r_base+1
    adc #0
    sta cz_f
    ; glyph
    lda cz_e
    clc
    adc #<term_chars
    sta cz_p2
    lda cz_f
    adc #>term_chars
    sta cz_p2+1
    ldy #0
    lda (cz_p2),y
    sta cz_a
    ; attr
    lda cz_e
    clc
    adc #<term_attr
    sta cz_p2
    lda cz_f
    adc #>term_attr
    sta cz_p2+1
    lda (cz_p2),y
    sta r_attr
    ; cursor cell -> toggle reverse
    lda r_row
    cmp r_trow
    bne @noc
    lda r_col
    cmp t_col
    bne @noc
    lda r_attr
    eor #ATTR_REV
    sta r_attr
@noc:
    ; colour
    lda cz_e
    clc
    adc #<term_color
    sta cz_p2
    lda cz_f
    adc #>term_color
    sta cz_p2+1
    lda (cz_p2),y
    sta cz_b
    lda r_attr
    and #ATTR_REV
    beq @norev
    lda cz_b
    lsr a
    lsr a
    lsr a
    lsr a
    sta cz_c
    lda cz_b
    and #$0F
    asl a
    asl a
    asl a
    asl a
    ora cz_c
    sta cz_b
@norev:
    ldy #0
    lda cz_b
    sta (cz_p0),y
    ; glyph -> r_buf
    lda cz_a
    jsr r_expand40
    ; r_buf -> bitmap cell: cell address = row base + col*8
    jsr r_cell_ptr
    jsr r_blit8
    ; advance screen matrix pointer
    inc cz_p0
    bne @ns
    inc cz_p0+1
@ns:
    inc r_col
    lda r_col
    cmp #40
    bne @again
    rts
@again:
    jmp @loop
.endif ; BUILD40

; ---------------------------------------------------------------------------
; r_cell_ptr: cz_q = cz_p1 + r_col*8 (address of the bitmap cell's first
;   byte: BITMAP + row*320 + col*8)
; ---------------------------------------------------------------------------
r_cell_ptr:
    lda #0
    sta cz_q+1
    lda r_col
    asl a
    rol cz_q+1
    asl a
    rol cz_q+1
    asl a
    rol cz_q+1
    clc
    adc cz_p1
    sta cz_q
    lda cz_q+1
    adc cz_p1+1
    sta cz_q+1
    rts

; ---------------------------------------------------------------------------
; r_blit8: r_buf[0..7] -> VIC hires bitmap cell at (cz_q), 8 consecutive bytes
;   The VIC-II fetches a hires bitmap cell exactly like a character: eight
;   consecutive bytes, one per pixel row.  Glyph row py of cell (row, col)
;   therefore lives at bitmap + row*320 + col*8 + py.
; ---------------------------------------------------------------------------
r_blit8:
    ldy #7
@l:
    lda r_buf,y
    sta (cz_q),y
    dey
    bpl @l
    rts

.ifndef BUILD40
; ---------------------------------------------------------------------------
; r_xnib: A = nibble, cz_c = combo<<4 -> A = r_xtab[combo<<4 | nibble]
; ---------------------------------------------------------------------------
r_xnib:
    ora cz_c
    tax
    lda r_xtab,x
    rts

; ---------------------------------------------------------------------------
; r_expand4: A = glyph index (0x20..0x9F), r_attr = attrs
;   -> 8 transformed nibbles at (cz_q)
; ---------------------------------------------------------------------------
r_expand4:
    sec
    sbc #$20
    bcs @ok
    lda #$7F
@ok:
    cmp #128
    bcc @in
    lda #$7F
@in:
    sta cz_b
    lda #0
    sta cz_p2+1
    lda cz_b
    asl a
    rol cz_p2+1
    asl a
    rol cz_p2+1
    sta cz_p2
    lda cz_p2
    clc
    adc #<font4
    sta cz_p2
    lda cz_p2+1
    adc #>font4
    sta cz_p2+1
    ; combo base = (r_attr & 3) << 4
    lda r_attr
    and #3
    asl a
    asl a
    asl a
    asl a
    sta cz_c
    lda #0
    sta cz_d
@l:
    ldy cz_d
    lda (cz_p2),y
    sta cz_b
    lsr a
    lsr a
    lsr a
    lsr a
    jsr r_xnib
    ldy #0
    sta (cz_q),y
    inc cz_q
    bne @n1
    inc cz_q+1
@n1:
    lda cz_b
    and #$0F
    jsr r_xnib
    ldy #0
    sta (cz_q),y
    inc cz_q
    bne @n2
    inc cz_q+1
@n2:
    inc cz_d
    lda cz_d
    cmp #4
    bne @l
    ; underline: row 7
    lda r_attr
    and #ATTR_UNDER
    beq @done
    lda cz_q
    sec
    sbc #1
    sta cz_q
    lda cz_q+1
    sbc #0
    sta cz_q+1
    ldy #0
    lda #$0F
    sta (cz_q),y
@done:
    rts

; ---------------------------------------------------------------------------
; r_draw80: render one 80-column row (40 VIC cells, two glyphs each)
; ---------------------------------------------------------------------------
r_draw80:
    lda #0
    sta r_col
@loop:
    ; left cell index = r_base + 2*r_col
    lda r_col
    asl a
    clc
    adc r_base
    sta cz_e
    lda r_base+1
    adc #0
    sta cz_f
    ; left glyph
    lda cz_e
    clc
    adc #<term_chars
    sta cz_p2
    lda cz_f
    adc #>term_chars
    sta cz_p2+1
    ldy #0
    lda (cz_p2),y
    sta cz_a
    ; left attr
    lda cz_e
    clc
    adc #<term_attr
    sta cz_p2
    lda cz_f
    adc #>term_attr
    sta cz_p2+1
    lda (cz_p2),y
    sta r_attr
    lda r_row
    cmp r_trow
    bne @l_no
    lda r_col
    asl a
    cmp t_col
    bne @l_no
    lda r_attr
    eor #ATTR_REV
    sta r_attr
@l_no:
    lda #<r_buf
    sta cz_q
    lda #>r_buf
    sta cz_q+1
    lda cz_a
    jsr r_expand4
    ; right cell index = cz_f:cz_e + 1
    inc cz_e
    bne @r_inc
    inc cz_f
@r_inc:
    lda cz_e
    clc
    adc #<term_chars
    sta cz_p2
    lda cz_f
    adc #>term_chars
    sta cz_p2+1
    ldy #0
    lda (cz_p2),y
    sta cz_a
    lda cz_e
    clc
    adc #<term_attr
    sta cz_p2
    lda cz_f
    adc #>term_attr
    sta cz_p2+1
    lda (cz_p2),y
    sta r_attr
    lda r_row
    cmp r_trow
    bne @r_no
    lda r_col
    asl a
    clc
    adc #1
    cmp t_col
    bne @r_no
    lda r_attr
    eor #ATTR_REV
    sta r_attr
@r_no:
    lda #<r_nib
    sta cz_q
    lda #>r_nib
    sta cz_q+1
    lda cz_a
    jsr r_expand4
    ; combine nibbles into r_buf, then blit the cell (8 contiguous bytes)
    ldy #0
@comb:
    lda r_buf,y
    asl a
    asl a
    asl a
    asl a
    ora r_nib,y
    sta r_buf,y
    iny
    cpy #8
    bne @comb
    jsr r_cell_ptr
    jsr r_blit8
    inc r_col
    lda r_col
    cmp #40
    bne @again
    rts
@again:
    jmp @loop

.endif ; BUILD80 renderer

; ---------------------------------------------------------------------------
; client font: only the one this build renders with (trimmed 128 glyphs)
; ---------------------------------------------------------------------------
.ifdef BUILD40
.segment "FONT8"
font8:
    .incbin "font8x8_c64_128.bin"
.else
.segment "FONT4"
font4:
    .incbin "font4x8_c64_128.bin"
.endif
