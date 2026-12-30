; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_cipher.s - OpenSSH "chacha20-poly1305@openssh.com" record cipher
;
; Uses the vendored c64-ChaCha20-Poly1305 low-level primitives (compact
; archive, shared sqtab / ct_mul_8x8 from c64-nist-curves) and implements the
; OpenSSH construction (PROTOCOL.chacha20poly1305 / draft-ietf-sshm-chacha20-
; poly1305):
;
;   64-byte KDF key material = K_main (first 32) || K_header (last 32)
;   nonce (12 bytes)         = 00 00 00 00 00 00 00 00 || be32(seq)
;   encrypted length         = len XOR ChaCha20(K_header, counter 0, nonce)[0..3]
;   encrypted body           = body XOR ChaCha20(K_main, counter 1, nonce)
;   Poly1305 key             = ChaCha20(K_main, counter 0, nonce)[0..31]
;   tag                      = Poly1305(encrypted_length || encrypted_body)
;
; Unlike RFC 8439 AEAD there is no padding or length footer; the MAC covers
; exactly the encrypted length (4 bytes) followed by the encrypted body.
;
; Public interface (all buffers/args in application variables):
;   c_srcp     pointer to the packet buffer
;   c_len16    byte count
;   c_keybase  pointer to the 64-byte KDF key (main at +0, header at +32)
;   c_seqp     pointer to the 4-byte little-endian packet sequence number
;
;   cipher_encrypt_packet   encrypt in place and append the 16-byte tag
;                           (c_len16 = 4 + packet_length, body multiple of 8)
;   cipher_decrypt_len      decrypt a 4-byte ciphertext length; result bytes
;                           (big-endian value) in cipher_len_be
;   cipher_decrypt_packet   verify tag and decrypt body in place
;                           (c_len16 = 4 + packet_length + 16)
;                           C=0 ok, C=1 authentication failure (buffer left
;                           untouched beyond the failed verification)
;
; The module owns no keys: it reads the KDF key block directly from `keys`
; (client_data.s) through the pointers supplied by the transport.
; ===========================================================================

.import chacha20_init, chacha20_block, chacha20_encrypt
.import poly1305_init, poly1305_update, poly1305_final
.import cc20_key, cc20_nonce, cc20_counter, cc20_remain_hi
.import poly_r, poly_s, poly1305_tag
.importzp cc20_work, cc20_data_ptr, cc20_remain, chacha20poly1305_zp_ptr1

.export cipher_encrypt_packet, cipher_decrypt_len, cipher_decrypt_packet
.export c_srcp, c_len16, c_keybase, c_seqp, cipher_len_be

.segment "BSS_APP"

c_srcp:       .res 2      ; input/output packet buffer
c_len16:      .res 2      ; byte count
c_keybase:    .res 2      ; 64-byte key material (main +0, header +32)
c_seqp:       .res 2      ; 4-byte little-endian sequence number
cipher_len_be: .res 4     ; decrypted packet length, big-endian wire order

c_buf:        .res 2      ; saved packet pointer
c_total:      .res 2      ; encrypted/plaintext prefix length (excl. tag)
c_body:       .res 2      ; body byte count
c_pcur:       .res 2      ; Poly1305 chunk cursor
c_prem:       .res 2      ; Poly1305 bytes remaining
c_diff:       .res 1      ; constant-time tag compare accumulator

.segment "CIPHER_CODE"

; ---------------------------------------------------------------------------
; small local helpers
; ---------------------------------------------------------------------------

; cp_make_nonce: cc20_nonce = 8 zero bytes || big-endian sequence number
cp_make_nonce:
    lda #0
    ldy #0
@z:
    sta cc20_nonce,y
    iny
    cpy #8
    bne @z
    lda c_seqp
    sta chacha20poly1305_zp_ptr1
    lda c_seqp+1
    sta chacha20poly1305_zp_ptr1+1
    ldy #3
    ldx #0
@n:
    lda (chacha20poly1305_zp_ptr1),y
    sta cc20_nonce+8,x
    dey
    inx
    cpx #4
    bne @n
    rts

; cp_copy_key: A = offset into key material (0 main, 32 header) -> cc20_key
cp_copy_key:
    clc
    adc c_keybase
    sta chacha20poly1305_zp_ptr1
    lda c_keybase+1
    adc #0
    sta chacha20poly1305_zp_ptr1+1
    ldy #0
@l:
    lda (chacha20poly1305_zp_ptr1),y
    sta cc20_key,y
    iny
    cpy #32
    bne @l
    rts

; cp_zero_counter: cc20_counter = 0
cp_zero_counter:
    lda #0
    sta cc20_counter
    sta cc20_counter+1
    sta cc20_counter+2
    sta cc20_counter+3
    rts

; cp_counter_one: cc20_counter = 1 (little endian)
cp_counter_one:
    lda #1
    sta cc20_counter
    lda #0
    sta cc20_counter+1
    sta cc20_counter+2
    sta cc20_counter+3
    rts

; cp_poly_key: main key, counter 0 -> first 32 keystream bytes -> poly_r/poly_s
;              then poly1305_init.  Clobbers A/X/Y, cc20_state/work.
cp_poly_key:
    lda #0
    jsr cp_copy_key
    jsr cp_zero_counter
    jsr chacha20_init
    jsr chacha20_block
    ldy #0
@pk:
    lda cc20_work,y
    sta poly_r,y
    lda cc20_work+16,y
    sta poly_s,y
    iny
    cpy #16
    bne @pk
    jmp poly1305_init

; cp_poly_compute: Poly1305 over c_buf[0..c_total-1] using the current key.
;   poly1305_init must have been called.  Feeds 240-byte (multiple of 16)
;   chunks, then the remainder, because poly1305_update() pads its final
;   partial block on every call.
cp_poly_compute:
    lda c_buf
    sta c_pcur
    lda c_buf+1
    sta c_pcur+1
    lda c_total
    sta c_prem
    lda c_total+1
    sta c_prem+1
@chunk:
    lda c_prem
    ora c_prem+1
    beq @done
    lda c_prem+1
    bne @take240
    lda c_prem
    cmp #240
    bcc @rest
@take240:
    lda #240
    sta cc20_remain
    lda c_pcur
    sta chacha20poly1305_zp_ptr1
    lda c_pcur+1
    sta chacha20poly1305_zp_ptr1+1
    jsr poly1305_update
    lda c_pcur
    clc
    adc #240
    sta c_pcur
    lda c_pcur+1
    adc #0
    sta c_pcur+1
    lda c_prem
    sec
    sbc #240
    sta c_prem
    lda c_prem+1
    sbc #0
    sta c_prem+1
    jmp @chunk
@rest:
    lda c_prem
    sta cc20_remain
    lda c_pcur
    sta chacha20poly1305_zp_ptr1
    lda c_pcur+1
    sta chacha20poly1305_zp_ptr1+1
    jsr poly1305_update
@done:
    jmp poly1305_final

; cp_xor_len: XOR the 4 bytes at c_buf with cc20_work[0..3] (in place)
cp_xor_len:
    lda c_buf
    sta chacha20poly1305_zp_ptr1
    lda c_buf+1
    sta chacha20poly1305_zp_ptr1+1
    ldy #0
@l:
    lda (chacha20poly1305_zp_ptr1),y
    eor cc20_work,y
    sta (chacha20poly1305_zp_ptr1),y
    iny
    cpy #4
    bne @l
    rts

; cp_crypt_body: encrypt/decrypt the body at c_buf+4 using main key,
;                counter 1, c_body bytes in place.
cp_crypt_body:
    lda #0
    jsr cp_copy_key
    jsr cp_counter_one
    jsr chacha20_init
    lda c_buf
    clc
    adc #4
    sta cc20_data_ptr
    lda c_buf+1
    adc #0
    sta cc20_data_ptr+1
    lda c_body
    sta cc20_remain
    lda c_body+1
    sta cc20_remain_hi
    jmp chacha20_encrypt

; ---------------------------------------------------------------------------
; cipher_encrypt_packet
; ---------------------------------------------------------------------------
cipher_encrypt_packet:
    lda c_srcp
    sta c_buf
    lda c_srcp+1
    sta c_buf+1
    lda c_len16
    sta c_total
    lda c_len16+1
    sta c_total+1
    ; c_body = c_total - 4
    lda c_total
    sec
    sbc #4
    sta c_body
    lda c_total+1
    sbc #0
    sta c_body+1

    jsr cp_make_nonce

    ; 1. encrypt the 4-byte length with the header key at counter 0
    lda #32
    jsr cp_copy_key
    jsr cp_zero_counter
    jsr chacha20_init
    jsr chacha20_block
    jsr cp_xor_len

    ; 2. derive the Poly1305 key from the main key at counter 0
    jsr cp_poly_key

    ; 3. encrypt the body with the main key at counter 1
    jsr cp_crypt_body

    ; 4. MAC the encrypted length + body
    jsr cp_poly_compute

    ; 5. append the 16-byte tag at c_buf + c_total
    lda c_buf
    clc
    adc c_total
    sta chacha20poly1305_zp_ptr1
    lda c_buf+1
    adc c_total+1
    sta chacha20poly1305_zp_ptr1+1
    ldy #0
@tag:
    lda poly1305_tag,y
    sta (chacha20poly1305_zp_ptr1),y
    iny
    cpy #16
    bne @tag
    clc
    rts

; ---------------------------------------------------------------------------
; cipher_decrypt_len: decrypt 4-byte ciphertext length at c_srcp
;   -> cipher_len_be (4 bytes, big-endian wire order, not validated)
; ---------------------------------------------------------------------------
cipher_decrypt_len:
    jsr cp_make_nonce
    lda #32
    jsr cp_copy_key
    jsr cp_zero_counter
    jsr chacha20_init
    jsr chacha20_block
    lda c_srcp
    sta chacha20poly1305_zp_ptr1
    lda c_srcp+1
    sta chacha20poly1305_zp_ptr1+1
    ldy #0
@l:
    lda (chacha20poly1305_zp_ptr1),y
    eor cc20_work,y
    sta cipher_len_be,y
    iny
    cpy #4
    bne @l
    clc
    rts

; ---------------------------------------------------------------------------
; cipher_decrypt_packet: verify tag then decrypt the body in place
;   in : c_srcp = encrypted length(4) || encrypted body || tag(16)
;        c_len16 = 4 + body_len + 16
;   out: C=0 ok, body decrypted in place; C=1 bad tag (buffer untouched)
; ---------------------------------------------------------------------------
cipher_decrypt_packet:
    lda c_srcp
    sta c_buf
    lda c_srcp+1
    sta c_buf+1
    ; c_total = c_len16 - 16 (encrypted length + body)
    lda c_len16
    sec
    sbc #16
    sta c_total
    lda c_len16+1
    sbc #0
    sta c_total+1
    ; c_body = c_total - 4
    lda c_total
    sec
    sbc #4
    sta c_body
    lda c_total+1
    sbc #0
    sta c_body+1

    jsr cp_make_nonce

    ; Poly1305 key from the main key at counter 0
    jsr cp_poly_key
    jsr cp_poly_compute

    ; constant-time tag comparison
    lda c_buf
    clc
    adc c_total
    sta chacha20poly1305_zp_ptr1
    lda c_buf+1
    adc c_total+1
    sta chacha20poly1305_zp_ptr1+1
    lda #0
    sta c_diff
    ldy #0
@cmp:
    lda poly1305_tag,y
    eor (chacha20poly1305_zp_ptr1),y
    ora c_diff
    sta c_diff
    iny
    cpy #16
    bne @cmp
    lda c_diff
    bne @bad

    ; tag is good: decrypt the body with the main key at counter 1
    jsr cp_crypt_body
    clc
    rts
@bad:
    sec
    rts
