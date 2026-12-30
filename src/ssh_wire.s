; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_wire.s - SSH binary wire encoding/decoding helpers (RFC 4251 §5)
;
; Writers advance the (wp) cursor; readers advance (rp) bounded by (rend).
; All strings are length-prefixed uint32 big-endian; all routines preserve
; nothing unless stated.  Errors are reported in carry (C=1 = malformed).
; ===========================================================================

.include "ssh_defs.inc"

.importzp wp, rp, rend, srcp, dstp, len16, val32, strp, strl
.importzp p1, p2, p3, mp_dst, i8, j8, tmp8, tmp16
.import mp_be

.export w_u8, w_len32, w_str, w_cstr, w_mem, w_mpint_be32, w_mpint_le32
.export r_u8, r_u32, r_str, r_take, r_skip, r_mpint32, str_eq_cstr, r_namelist_has
.export mem_copy, cstr_len

.segment "CODE"

; --- w_u8: A -> [wp++] -------------------------------------------------------
w_u8:
    ldy #0
    sta (wp),y
    inc wp
    bne @done
    inc wp+1
@done:
    rts

; --- w_len32: write len16 as a big-endian uint32 (len16 preserved) -----------
w_len32:
    lda #0
    jsr w_u8
    jsr w_u8
    lda len16+1
    jsr w_u8
    lda len16
    jmp w_u8

; --- mem_copy: copy len16 bytes srcp -> dstp; advances both pointers ---------
mem_copy:
@loop:
    lda len16
    ora len16+1
    beq @done
    ldy #0
    lda (srcp),y
    sta (dstp),y
    inc srcp
    bne @n1
    inc srcp+1
@n1:
    inc dstp
    bne @n2
    inc dstp+1
@n2:
    lda len16
    bne @n3
    dec len16+1
@n3:
    dec len16
    jmp @loop
@done:
    rts

; --- w_mem: copy len16 bytes from srcp to wp ---------------------------------
w_mem:
    lda dstp
    pha
    lda dstp+1
    pha
    lda wp
    sta dstp
    lda wp+1
    sta dstp+1
    jsr mem_copy
    lda dstp
    sta wp
    lda dstp+1
    sta wp+1
    pla
    sta dstp+1
    pla
    sta dstp
    rts

; --- w_str: uint32 length + bytes (srcp/len16) -------------------------------
w_str:
    jsr w_len32
    jmp w_mem

; --- w_cstr: uint32 length + NUL-terminated string at srcp -------------------
w_cstr:
    ldy #0
@len:
    lda (srcp),y
    beq @got
    iny
    bne @len
@got:
    tya
    sta len16
    lda #0
    sta len16+1
    jmp w_str

; --- w_mpint_be32: SSH mpint from 32-byte big-endian unsigned at srcp --------
; Leading zero bytes are stripped; a 0x00 sign byte is prepended when the first
; significant byte has bit 7 set; all-zero encodes as an empty string.
w_mpint_be32:
    ldy #0
@strip:
    cpy #32
    bcs @zero
    lda (srcp),y
    bne @found
    iny
    bne @strip
@found:
    sty i8                   ; number of leading zero bytes
    lda #32
    sec
    sbc i8
    sta len16                ; significant bytes (1..32)
    lda #0
    sta len16+1
    ldy i8
    lda (srcp),y
    bmi @needsign
    ; advance srcp past the leading zeros, write string
    lda srcp
    clc
    adc i8
    sta srcp
    lda srcp+1
    adc #0
    sta srcp+1
    jmp w_str
@needsign:
    lda len16
    sta tmp8                 ; remaining significant bytes
    inc len16                ; total = remaining + 1
    jsr w_len32
    lda #0
    jsr w_u8
    lda tmp8
    sta len16
    lda #0
    sta len16+1
    lda srcp
    clc
    adc i8
    sta srcp
    lda srcp+1
    adc #0
    sta srcp+1
    jmp w_mem
@zero:
    lda #0
    sta len16
    sta len16+1
    jmp w_str

; --- w_mpint_le32: SSH mpint from 32-byte little-endian unsigned at srcp -----
; Lives in its own segment (WIRE_HIGH): the client parks it in the 33-byte
; alignment hole at $84DF in HIGH so BANK keeps room for the KEX code.
.segment "WIRE_HIGH"
w_mpint_le32:
    ldy #31
    ldx #0
@rev:
    lda (srcp),y
    sta mp_be,x
    inx
    dey
    bpl @rev
    lda #<mp_be
    sta srcp
    lda #>mp_be
    sta srcp+1
    jmp w_mpint_be32
.segment "CODE"

; --- cstr_len: len16 = length of NUL-terminated string at srcp (max 255) -----
cstr_len:
    ldy #0
@loop:
    lda (srcp),y
    beq @done
    iny
    bne @loop
@done:
    tya
    sta len16
    lda #0
    sta len16+1
    rts

; --- r_u8: A = *rp++, C=1 if at end ------------------------------------------
r_u8:
    lda rp+1
    cmp rend+1
    bcc @ok
    bne @fail
    lda rp
    cmp rend
    bcs @fail
@ok:
    ldy #0
    lda (rp),y
    inc rp
    bne @done
    inc rp+1
@done:
    clc
    rts
@fail:
    sec
    rts

; --- r_u32: read big-endian uint32 into val32[0..3] --------------------------
r_u32:
    ldx #0
@loop:
    jsr r_u8
    bcs @fail
    sta val32,x
    inx
    cpx #4
    bne @loop
    clc
    rts
@fail:
    sec
    rts

; --- r_take: take len16 bytes from rp; strp/strl = slice; C=1 if short -------
r_take:
    lda rp
    clc
    adc len16
    sta tmp16
    lda rp+1
    adc len16+1
    sta tmp16+1
    bcs @fail
    lda tmp16+1
    cmp rend+1
    bcc @ok
    bne @fail
    lda tmp16
    cmp rend
    bcc @ok
    bne @fail
    ; equal to rend is allowed
@ok:
    lda rp
    sta strp
    lda rp+1
    sta strp+1
    lda len16
    sta strl
    lda len16+1
    sta strl+1
    lda tmp16
    sta rp
    lda tmp16+1
    sta rp+1
    clc
    rts
@fail:
    sec
    rts

; --- r_skip: advance rp by len16 ---------------------------------------------
r_skip:
    jmp r_take

; --- r_str: read string slice (uint32 length <= 65535) -----------------------
r_str:
    jsr r_u32
    bcs @fail
    lda val32+0
    ora val32+1
    bne @fail                ; length > 65535: unsupported / malformed
    lda val32+2
    sta len16+1
    lda val32+3
    sta len16
    jsr r_take
    bcs @fail
    clc
    rts
@fail:
    sec
    rts

; --- str_eq_cstr: compare slice (strp/strl) with NUL-terminated string at srcp
; Returns Z=1 on exact equality, Z=0 otherwise.  Clobbers A, Y, srcp.
str_eq_cstr:
    lda strl+1
    bne @no                  ; our tokens are < 256 bytes
    ldy #0
@loop:
    lda (srcp),y
    beq @end
    cpy strl
    bcs @no
    cmp (strp),y
    bne @no
    iny
    bne @loop
@end:
    cpy strl
    bne @no
    lda #0
    rts
@no:
    lda #1
    rts

; --- r_namelist_has: does name-list (strp/strl) contain token at (srcp)?
; Returns Z=1 if present.  Clobbers A, X, Y, strp, strl, p1, p2, p3, srcp.
r_namelist_has:
    lda strp
    sta p1
    lda strp+1
    sta p1+1
    lda strp
    clc
    adc strl
    sta p2
    lda strp+1
    adc strl+1
    sta p2+1
@token:
    lda p1+1
    cmp p2+1
    bcc @scan
    bne @no
    lda p1
    cmp p2
    bcs @no
@scan:
    lda p1
    sta p3
    lda p1+1
    sta p3+1
@find:
    lda p1+1
    cmp p2+1
    bcc @notend
    bne @atend
    lda p1
    cmp p2
    bcs @atend
@notend:
    ldy #0
    lda (p1),y
    cmp #','
    beq @atend
    inc p1
    bne @find
    inc p1+1
    jmp @find
@atend:
    lda p3
    sta strp
    lda p3+1
    sta strp+1
    lda p1
    sec
    sbc p3
    sta strl
    lda p1+1
    sbc p3+1
    sta strl+1
    jsr str_eq_cstr
    bne @advance
    lda #0
    rts
@advance:
    lda p1+1
    cmp p2+1
    bcc @comma
    bne @no
    lda p1
    cmp p2
    bcs @no
@comma:
    inc p1
    bne @token
    inc p1+1
    jmp @token
@no:
    lda #1
    rts

; --- r_mpint32: parse SSH mpint into 32-byte big-endian at (mp_dst) ----------
; Accepts canonical non-negative integers that fit in 32 bytes.  RFC 4251
; section 5: an mpint is the shortest big-endian two's-complement form, so
;   len 1..32, first byte nonzero and bit 7 clear  -> the bytes are the
;                                                     magnitude, left-padded
;     (this includes a 31-byte magnitude whose top bit is clear)
;   len 2..33, first byte 0x00 and second byte bit 7 set -> the 0x00 is the
;     sign byte of a positive value; strip it and left-pad the magnitude
;     (len 33 = 32-byte magnitude like a host-key r >= 2^255; len 32 = a
;     31-byte magnitude with its top bit set: 00 a4 68 ... is canonical)
; Rejects zero (len 0, or len 1 with 0x00), negative (bit 7 set without a
; sign byte), oversized and non-canonical leading zeros.
; C=0 ok, C=1 rejected.
r_mpint32:
    jsr r_str
    bcc :+
    jmp @fail
:   lda strl+1
    beq :+
    jmp @fail
:   lda strl
    bne :+
    jmp @fail                ; zero value / empty
:   cmp #34
    bcc :+
    jmp @fail                ; > 33 bytes: does not fit in 32
:   ldy #0
    lda (strp),y
    beq @sign_byte
    bmi @neg
    jmp @have_mag             ; magnitude = the whole string (1..32)
@neg:
    jmp @fail                ; negative (bit 7 set, no 0x00 sign byte)
@sign_byte:
    ; leading 0x00: only canonical as the sign byte of a positive value
    lda strl
    cmp #2
    bcs :+
    jmp @fail                ; len 1 with 0x00 = value 0
:   iny
    lda (strp),y
    bmi :+
    jmp @fail                ; 0x00 before a byte with bit 7 clear: non-canonical
:   ; strip the sign byte: magnitude = len-1 bytes (1..32), first byte bit 7 set
    inc strp
    bne :+
    inc strp+1
:   dec strl
@have_mag:
    ; magnitude length must be 1..32 (33 non-prefixed bytes never fit)
    lda strl
    cmp #33
    bcc :+
    jmp @fail
:
    ; zero-fill mp_dst[0 .. 32-len)
    lda #32
    sec
    sbc strl
    sta len16
    lda #0
    sta len16+1
    lda mp_dst
    sta dstp
    lda mp_dst+1
    sta dstp+1
    lda len16
    beq @copybody
    ldx len16
    ldy #0
    lda #0
@pad:
    sta (dstp),y
    iny
    dex
    bne @pad
    ; dstp += pad
    lda dstp
    clc
    adc len16
    sta dstp
    lda dstp+1
    adc #0
    sta dstp+1
@copybody:
    lda strl
    sta len16
    lda strp
    sta srcp
    lda strp+1
    sta srcp+1
    jsr mem_copy
    clc
    rts
@fail:
    sec
    rts
