; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; cipher_test.s - vector-driven test harness for src/ssh_cipher.s
;
; Inputs injected through the ld65 map labels:
;   tin_key       64-byte KDF key material
;   tin_seq       4-byte little-endian sequence number
;   tin_pt_len    2-byte little-endian plaintext packet length (>= 8, body
;                 a multiple of 8)
;   tin_pt        plaintext packet bytes (length, body, padding)
;   tin_ct        expected ciphertext: 4 + body + 16 bytes
;   tin_ct_len    2-byte little-endian ciphertext length (pt_len + 16)
;   tin_tamper    0 = skip tamper check, 1 = flip one ciphertext byte
;
; Outputs:
;   tout_ct_len   pt_len + 16
;   tout_ct       ciphertext produced by cipher_encrypt_packet
;   tout_len_be   plaintext length returned by cipher_decrypt_len
;   work          plaintext recovered by cipher_decrypt_packet (must equal
;                 tin_pt)
;   tout_st1      0 if decrypt succeeded, 1 if it failed
;   tout_st2      0 if tampered ciphertext was rejected (1 = accepted)
;
; Ends by writing $DFFF (halts tools/emu6502).
; ===========================================================================

.import chacha20_init, chacha20_block, chacha20_encrypt
.import poly1305_init, poly1305_update, poly1305_final
.import cc20_key, cc20_nonce, cc20_counter, cc20_remain_hi
.import poly_r, poly_s, poly1305_tag, cc20_work
.importzp cc20_data_ptr, cc20_remain, chacha20poly1305_zp_ptr1
.import mul_tables_init
.import c_srcp, c_len16, c_keybase, c_seqp, cipher_len_be
.import cipher_encrypt_packet, cipher_decrypt_len, cipher_decrypt_packet

.export tin_key, tin_seq, tin_pt_len, tin_pt, tin_ct, tin_ct_len, tin_tamper
.export tout_ct_len, tout_ct, tout_len_be, tout_st1, tout_st2, work

.segment "ZEROPAGE"
t_ptr:  .res 2
t_cnt:  .res 2
t_tmp:  .res 2

.segment "LOADADDR"
    .word $0801

.segment "CODE"
basic_stub:
    .byte $0B, $08, $0A, $00, $9E, $32, $30, $36, $31, $00, $00, $00

start:
    sei
    cld
    ldx #$FF
    txs

    jsr mul_tables_init

    ; --- encrypt: copy tin_pt -> work, encrypt in place ---
    lda #<tin_pt
    sta t_ptr
    lda #>tin_pt
    sta t_ptr+1
    lda #<work
    sta t_cnt
    lda #>work
    sta t_cnt+1
    lda tin_pt_len
    sta t_tmp
    lda tin_pt_len+1
    sta t_tmp+1
    jsr t_memcpy

    lda #<tin_key
    sta c_keybase
    lda #>tin_key
    sta c_keybase+1
    lda #<tin_seq
    sta c_seqp
    lda #>tin_seq
    sta c_seqp+1
    lda #<work
    sta c_srcp
    lda #>work
    sta c_srcp+1
    lda tin_pt_len
    sta c_len16
    lda tin_pt_len+1
    sta c_len16+1
    jsr cipher_encrypt_packet

    ; tout_ct_len = tin_pt_len + 16
    lda tin_pt_len
    clc
    adc #16
    sta tout_ct_len
    lda tin_pt_len+1
    adc #0
    sta tout_ct_len+1

    ; copy produced ciphertext -> tout_ct
    lda #<work
    sta t_ptr
    lda #>work
    sta t_ptr+1
    lda #<tout_ct
    sta t_cnt
    lda #>tout_ct
    sta t_cnt+1
    lda tout_ct_len
    sta t_tmp
    lda tout_ct_len+1
    sta t_tmp+1
    jsr t_memcpy

    ; --- decrypt length from tin_ct ---
    lda #<tin_ct
    sta c_srcp
    lda #>tin_ct
    sta c_srcp+1
    lda #4
    sta c_len16
    lda #0
    sta c_len16+1
    jsr cipher_decrypt_len
    ldy #0
@cpl:
    lda cipher_len_be,y
    sta tout_len_be,y
    iny
    cpy #4
    bne @cpl

    ; --- decrypt packet: copy tin_ct -> work, decrypt in place ---
    lda #<tin_ct
    sta t_ptr
    lda #>tin_ct
    sta t_ptr+1
    lda #<work
    sta t_cnt
    lda #>work
    sta t_cnt+1
    lda tin_ct_len
    sta t_tmp
    lda tin_ct_len+1
    sta t_tmp+1
    jsr t_memcpy

    lda #<work
    sta c_srcp
    lda #>work
    sta c_srcp+1
    lda tin_ct_len
    sta c_len16
    lda tin_ct_len+1
    sta c_len16+1
    jsr cipher_decrypt_packet
    lda #0
    bcc :+
    lda #1
:
    sta tout_st1

    ; --- tamper check (if enabled): flip the last tag byte ---
    lda #0
    sta tout_st2
    lda tin_tamper
    beq @done
    lda #<tin_ct
    sta t_ptr
    lda #>tin_ct
    sta t_ptr+1
    lda #<work2
    sta t_cnt
    lda #>work2
    sta t_cnt+1
    lda tin_ct_len
    sta t_tmp
    lda tin_ct_len+1
    sta t_tmp+1
    jsr t_memcpy
    ; flip the last ciphertext byte (part of the tag)
    lda tin_ct_len
    clc
    adc #<work2
    sta t_ptr
    lda tin_ct_len+1
    adc #>work2
    sta t_ptr+1
    lda t_ptr
    sec
    sbc #1
    sta t_ptr
    lda t_ptr+1
    sbc #0
    sta t_ptr+1
    ldy #0
    lda (t_ptr),y
    eor #$01
    sta (t_ptr),y

    lda #<work2
    sta c_srcp
    lda #>work2
    sta c_srcp+1
    lda tin_ct_len
    sta c_len16
    lda tin_ct_len+1
    sta c_len16+1
    jsr cipher_decrypt_packet
    lda #0
    bcs :+
    lda #1                 ; accepted a tampered packet
:
    sta tout_st2

@done:
    lda #0
    sta $DFFF
@idle:
    jmp @idle

; t_memcpy: copy t_tmp bytes from (t_ptr) to (t_cnt)
t_memcpy:
    lda t_tmp
    ora t_tmp+1
    beq @done
    ldy #0
    lda (t_ptr),y
    sta (t_cnt),y
    inc t_ptr
    bne :+
    inc t_ptr+1
:
    inc t_cnt
    bne :+
    inc t_cnt+1
:
    lda t_tmp
    bne :+
    dec t_tmp+1
:
    dec t_tmp
    jmp t_memcpy
@done:
    rts

.segment "APP"

tin_key:      .res 64
tin_seq:      .res 4
tin_pt_len:   .res 2
tin_ct_len:   .res 2
tin_tamper:   .res 1
tin_pt:       .res 1100
tin_ct:       .res 1120
work:         .res 1120
work2:        .res 1120
tout_ct:      .res 1120
tout_ct_len:  .res 2
tout_len_be:  .res 4
tout_st1:     .res 1
tout_st2:     .res 1
