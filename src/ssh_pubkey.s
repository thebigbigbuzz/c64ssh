; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_pubkey.s - SSH public-key authentication (ecdsa-sha2-nistp256)
;
; Signing uses ECDSA P-256 with deterministic RFC 6979 nonces (HMAC-SHA256).
; P-256 arithmetic comes from c64-nist-curves:
;   ec_scalar_mul        constant-time fixed-base k*G (comb table in REU bank 2)
;   ec_jacobian_to_affine
;   fp_mod_mul_n / fp_mod_add / fp_mod_inv  (mod group order n)
; SHA-256 and the HMAC-SHA256 construction come from c64-sha2.
;
; Entry points:
;   ssh_pubkey_prepare        d -> public key blob (pubkey_blob)
;   ssh_pubkey_sign           sign sig_hash with auth_priv -> sig_r/s, sig_blob
;   ssh_pubkey_build_request  build SSH_MSG_USERAUTH_REQUEST with signature
;                             (uses session_id, auth_user, auth_priv)
;
; Status: ssh_status = AUTH_OK / AUTH_ERR_KEY / AUTH_ERR_SIGN
; ===========================================================================

.include "ssh_defs.inc"

.importzp wp, rp, rend, srcp, dstp, len16, strp, strl
.importzp p1, p2, p3, mp_dst, i8, j8, tmp8, tmp16
.importzp inptr, inlen, tx_len, ssh_status, ssh_stage
.importzp hm_keyp, hm_keylen, hm_msgp, hm_msglen
.importzp fp_src1, fp_src2, fp_dst, fp_misc, ec_scalar_ptr
.importzp sha2_src, sha2_len

.import w_u8, w_len32, w_str, w_cstr, w_mem, w_mpint_be32, mem_copy, cstr_len

.import sha256_init, sha256_update, sha256_final, sha256_compress
.import sha256_block, sha256_digest

.import ec_scalar_mul, ec_jacobian_to_affine, fp_reverse32
.import fp_mod_mul_n, fp_mod_add, fp_mod_inv, ec_set_modn
.import ec_affine_x, ec_affine_y, fp_r0

.import auth_user, auth_priv, auth_hash, pubkey_blob, pubkey_blob_len
.import sig_r, sig_s, sig_blob, sig_blob_len
.import rfc_v, rfc_k, rfc_x, rfc_h1, rfc_kout
.import sign_buf, sign_len, tx_buf, session_id
.import pub_x, pub_y, x_be, r_le, d_le, rd_le, h_le, sum_le, k_le, kinv_le, s_le
.import sig_hash, hm_kblk, hm_msg, hm_inner, hm_out, sig_inner, req_len

.import str_ecdsa_sha2, str_nistp256, str_ssh_connection, str_publickey
.import str_n256, str_n256_half
.import cm_k

.export ssh_pubkey_prepare, ssh_pubkey_sign, ssh_pubkey_build_request
.export hmac_sha256, mod_n_be, be32_is_zero, be32_lt_n

.segment "PUB_CODE"

; ---------------------------------------------------------------------------
; 32-byte big-endian helpers
; ---------------------------------------------------------------------------

; be32_is_zero: srcp -> Z=1 iff all 32 bytes are zero
be32_is_zero:
    ldy #0
    lda #0
@l:
    ora (srcp),y
    iny
    cpy #32
    bne @l
    cmp #0
    rts

; be32_lt_n: srcp -> C=1 iff (srcp) < n
be32_lt_n:
    ldy #0
@l:
    lda (srcp),y
    cmp str_n256,y
    bcc @lt
    bne @ge
    iny
    cpy #32
    bne @l
@ge:
    clc
    rts
@lt:
    sec
    rts

; be32_gt_half: srcp -> C=1 iff (srcp) > n/2
be32_gt_half:
    ldy #0
@l:
    lda (srcp),y
    cmp str_n256_half,y
    bcc @le
    bne @gt
    iny
    cpy #32
    bne @l
@le:
    clc
    rts
@gt:
    sec
    rts

; mod_n_be: (srcp) mod n -> (dstp); input < 2^256, n > 2^255
mod_n_be:
    ldy #0
@cmp:
    lda (srcp),y
    cmp str_n256,y
    bcc @copy
    bne @sub
    iny
    cpy #32
    bne @cmp
@sub:
    ldy #31
    sec
@sl:
    lda (srcp),y
    sbc str_n256,y
    sta (dstp),y
    dey
    bpl @sl
    rts
@copy:
    ldy #0
@cl:
    lda (srcp),y
    sta (dstp),y
    iny
    cpy #32
    bne @cl
    rts

; ---------------------------------------------------------------------------
; hmac_sha256: HMAC-SHA256(key, msg)
;   in : hm_keyp / hm_keylen (<= 64 bytes), hm_msgp / hm_msglen (<= 65535)
;   out: 32 bytes at hm_out
; ---------------------------------------------------------------------------
hmac_sha256:
    ; zero the 64-byte padded key block
    ldy #0
    lda #0
@zero:
    sta hm_kblk,y
    iny
    cpy #64
    bne @zero
    ; copy key
    lda hm_keyp
    sta srcp
    lda hm_keyp+1
    sta srcp+1
    lda #<hm_kblk
    sta dstp
    lda #>hm_kblk
    sta dstp+1
    lda hm_keylen
    sta len16
    lda hm_keylen+1
    sta len16+1
    jsr mem_copy

    ; inner = SHA256(K^ipad || msg)
    jsr sha256_init
    ldx #63
@ip:
    lda hm_kblk,x
    eor #$36
    sta sha256_block,x
    dex
    bpl @ip
    jsr sha256_compress
    lda hm_msgp
    sta sha2_src
    lda hm_msgp+1
    sta sha2_src+1
    lda hm_msglen
    sta sha2_len
    lda hm_msglen+1
    sta sha2_len+1
    jsr sha256_update
    jsr sha256_final
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<hm_inner
    sta dstp
    lda #>hm_inner
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; outer = SHA256(K^opad || inner)
    jsr sha256_init
    ldx #63
@op:
    lda hm_kblk,x
    eor #$5c
    sta sha256_block,x
    dex
    bpl @op
    jsr sha256_compress
    lda #<hm_inner
    sta sha2_src
    lda #>hm_inner
    sta sha2_src+1
    lda #32
    sta sha2_len
    lda #0
    sta sha2_len+1
    jsr sha256_update
    jsr sha256_final
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<hm_out
    sta dstp
    lda #>hm_out
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jmp mem_copy

; ---------------------------------------------------------------------------
; RFC 6979 DRBG helpers (HMAC-SHA256, qlen = 256)
; ---------------------------------------------------------------------------

; drbg_hmac_k: rfc_k = HMAC(rfc_k, hm_msg[0..hm_msglen))
drbg_hmac_k:
    lda #<rfc_k
    sta hm_keyp
    lda #>rfc_k
    sta hm_keyp+1
    lda #32
    sta hm_keylen
    lda #0
    sta hm_keylen+1
    lda #<hm_msg
    sta hm_msgp
    lda #>hm_msg
    sta hm_msgp+1
    jsr hmac_sha256
    lda #<hm_out
    sta srcp
    lda #>hm_out
    sta srcp+1
    lda #<rfc_k
    sta dstp
    lda #>rfc_k
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    rts

; helper: copy 32 bytes from srcp to dstp
copy32:
    lda #32
    sta len16
    lda #0
    sta len16+1
    jmp mem_copy

; drbg_hmac_v: V = HMAC(K, V) using a 32-byte message at rfc_v
drbg_hmac_v:
    lda #<rfc_v
    sta srcp
    lda #>rfc_v
    sta srcp+1
    lda #<hm_msg
    sta dstp
    lda #>hm_msg
    sta dstp+1
    jsr copy32
    lda #32
    sta hm_msglen
    lda #0
    sta hm_msglen+1
    jsr drbg_hmac_k
    lda #<hm_out
    sta srcp
    lda #>hm_out
    sta srcp+1
    lda #<rfc_v
    sta dstp
    lda #>rfc_v
    sta dstp+1
    jmp copy32

; drbg_step_update: HMAC update with separator byte in A (0x00 or 0x01)
;   K = HMAC(K, V || sep || int2octets(d) || bits2octets(h))
;   V = HMAC(K, V)
drbg_step_update:
    sta tmp8
    ; hm_msg = V || sep || x || h1  (97 bytes)
    lda #<rfc_v
    sta srcp
    lda #>rfc_v
    sta srcp+1
    lda #<hm_msg
    sta dstp
    lda #>hm_msg
    sta dstp+1
    jsr copy32
    lda tmp8
    ldy #0
    sta (dstp),y
    inc dstp
    bne :+
    inc dstp+1
:   lda #<rfc_x
    sta srcp
    lda #>rfc_x
    sta srcp+1
    jsr copy32
    lda #<rfc_h1
    sta srcp
    lda #>rfc_h1
    sta srcp+1
    jsr copy32
    lda #97
    sta hm_msglen
    lda #0
    sta hm_msglen+1
    jsr drbg_hmac_k
    ; rfc_k = hm_out
    lda #<hm_out
    sta srcp
    lda #>hm_out
    sta srcp+1
    lda #<rfc_k
    sta dstp
    lda #>rfc_k
    sta dstp+1
    jsr copy32
    jmp drbg_hmac_v

; drbg_reseed_reject: after an invalid candidate k, K = HMAC(K, V||0x00); V = HMAC(K,V)
drbg_reseed_reject:
    lda #<rfc_v
    sta srcp
    lda #>rfc_v
    sta srcp+1
    lda #<hm_msg
    sta dstp
    lda #>hm_msg
    sta dstp+1
    jsr copy32
    lda #0
    ldy #0
    sta (dstp),y
    lda #33
    sta hm_msglen
    lda #0
    sta hm_msglen+1
    jsr drbg_hmac_k
    lda #<hm_out
    sta srcp
    lda #>hm_out
    sta srcp+1
    lda #<rfc_k
    sta dstp
    lda #>rfc_k
    sta dstp+1
    jsr copy32
    jmp drbg_hmac_v

; ---------------------------------------------------------------------------
; ssh_pubkey_prepare: auth_priv (d, big-endian) -> pubkey_blob
; ---------------------------------------------------------------------------
ssh_pubkey_prepare:
    ; 1 <= d < n
    lda #<auth_priv
    sta srcp
    lda #>auth_priv
    sta srcp+1
    jsr be32_is_zero
    bne @d_ok
    jmp @bad
@d_ok:
    jsr be32_lt_n
    bcs @d_ok2
    jmp @bad
@d_ok2:
    ; Q = d*G
    lda #<auth_priv
    sta ec_scalar_ptr
    lda #>auth_priv
    sta ec_scalar_ptr+1
    jsr ec_scalar_mul
    bcc @mul_ok
    jmp @bad
@mul_ok:
    jsr ec_jacobian_to_affine
    bcc @aff_ok
    jmp @bad
@aff_ok:
    jsr wipe_cmk          ; the comb leaves a copy of d in cm_k
    ; x,y from LE to BE
    lda #<ec_affine_x
    sta fp_src1
    lda #>ec_affine_x
    sta fp_src1+1
    lda #<pub_x
    sta fp_dst
    lda #>pub_x
    sta fp_dst+1
    jsr fp_reverse32
    lda #<ec_affine_y
    sta fp_src1
    lda #>ec_affine_y
    sta fp_src1+1
    lda #<pub_y
    sta fp_dst
    lda #>pub_y
    sta fp_dst+1
    jsr fp_reverse32

    ; pubkey_blob = string(HOSTKEY) || string("nistp256") || string(0x04||X||Y)
    lda #<pubkey_blob
    sta wp
    lda #>pubkey_blob
    sta wp+1
    lda #<str_ecdsa_sha2
    sta srcp
    lda #>str_ecdsa_sha2
    sta srcp+1
    jsr w_cstr
    lda #<str_nistp256
    sta srcp
    lda #>str_nistp256
    sta srcp+1
    jsr w_cstr
    ; Q string: 65 bytes
    lda #65
    sta len16
    lda #0
    sta len16+1
    jsr w_len32
    lda #$04
    jsr w_u8
    lda #<pub_x
    sta srcp
    lda #>pub_x
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr w_mem
    lda #<pub_y
    sta srcp
    lda #>pub_y
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr w_mem
    lda wp
    sec
    sbc #<pubkey_blob
    sta pubkey_blob_len
    lda wp+1
    sbc #>pubkey_blob
    sta pubkey_blob_len+1
    lda #AUTH_OK
    sta ssh_status
    clc
    rts
@bad:
    jsr wipe_cmk
    lda #AUTH_ERR_KEY
    sta ssh_status
    sec
    rts

; ---------------------------------------------------------------------------
; ssh_pubkey_sign: RFC 6979 ECDSA P-256 signature over sig_hash (32 BE)
;   in : auth_priv (d BE), sig_hash (32 BE), comb table precomputed
;   out: sig_r, sig_s, sig_blob / sig_blob_len
; ---------------------------------------------------------------------------
ssh_pubkey_sign:
    ; validate 1 <= d < n before signing with it
    lda #<auth_priv
    sta srcp
    lda #>auth_priv
    sta srcp+1
    jsr be32_is_zero
    bne @d_ok
    lda #AUTH_ERR_KEY
    sta ssh_status
    sec
    rts
@d_ok:
    jsr be32_lt_n
    bcs @d_ok2
    lda #AUTH_ERR_KEY
    sta ssh_status
    sec
    rts
@d_ok2:
    ; rfc_x = auth_priv
    lda #<auth_priv
    sta srcp
    lda #>auth_priv
    sta srcp+1
    lda #<rfc_x
    sta dstp
    lda #>rfc_x
    sta dstp+1
    jsr copy32
    ; rfc_h1 = sig_hash mod n
    lda #<sig_hash
    sta srcp
    lda #>sig_hash
    sta srcp+1
    lda #<rfc_h1
    sta dstp
    lda #>rfc_h1
    sta dstp+1
    jsr mod_n_be

    ; V = 0x01 * 32, K = 0x00 * 32
    ldy #0
@initv:
    lda #1
    sta rfc_v,y
    lda #0
    sta rfc_k,y
    iny
    cpy #32
    bne @initv

    lda #$00
    jsr drbg_step_update
    lda #$01
    jsr drbg_step_update

    lda #0
    sta i8                   ; attempt counter
@candidate:
    inc i8
    lda i8
    cmp #64
    bcc :+
    jmp @fail
:   ; V = HMAC(K, V)
    jsr drbg_hmac_v
    ; candidate k = rfc_v
    lda #<rfc_v
    sta srcp
    lda #>rfc_v
    sta srcp+1
    lda #<rfc_kout
    sta dstp
    lda #>rfc_kout
    sta dstp+1
    jsr copy32

    ; require 1 <= k < n
    lda #<rfc_kout
    sta srcp
    lda #>rfc_kout
    sta srcp+1
    jsr be32_is_zero
    bne :+
    jmp @reject
:   jsr be32_lt_n
    bcs :+
    jmp @reject
:

    ; R = k*G
    lda #<rfc_kout
    sta ec_scalar_ptr
    lda #>rfc_kout
    sta ec_scalar_ptr+1
    jsr ec_scalar_mul
    bcc :+
    jmp @reject
:   jsr ec_jacobian_to_affine
    bcc :+
    jmp @reject
:
    ; x_be = reverse(ec_affine_x)
    lda #<ec_affine_x
    sta fp_src1
    lda #>ec_affine_x
    sta fp_src1+1
    lda #<x_be
    sta fp_dst
    lda #>x_be
    sta fp_dst+1
    jsr fp_reverse32
    ; r = x mod n
    lda #<x_be
    sta srcp
    lda #>x_be
    sta srcp+1
    lda #<sig_r
    sta dstp
    lda #>sig_r
    sta dstp+1
    jsr mod_n_be
    ; r != 0
    lda #<sig_r
    sta srcp
    lda #>sig_r
    sta srcp+1
    jsr be32_is_zero
    bne :+
    jmp @reject
:

    ; ---- s = k^-1 * (h + r*d) mod n ----
    ; r_le = reverse(sig_r)
    lda #<sig_r
    sta fp_src1
    lda #>sig_r
    sta fp_src1+1
    lda #<r_le
    sta fp_dst
    lda #>r_le
    sta fp_dst+1
    jsr fp_reverse32
    ; d_le = reverse(auth_priv)
    lda #<auth_priv
    sta fp_src1
    lda #>auth_priv
    sta fp_src1+1
    lda #<d_le
    sta fp_dst
    lda #>d_le
    sta fp_dst+1
    jsr fp_reverse32
    ; rd = r*d mod n
    lda #<r_le
    sta fp_src1
    lda #>r_le
    sta fp_src1+1
    lda #<d_le
    sta fp_src2
    lda #>d_le
    sta fp_src2+1
    lda #<rd_le
    sta fp_dst
    lda #>rd_le
    sta fp_dst+1
    jsr fp_mod_mul_n
    ; h_le = reverse(rfc_h1)
    lda #<rfc_h1
    sta fp_src1
    lda #>rfc_h1
    sta fp_src1+1
    lda #<h_le
    sta fp_dst
    lda #>h_le
    sta fp_dst+1
    jsr fp_reverse32
    ; sum = h + rd mod n
    jsr ec_set_modn
    lda #<h_le
    sta fp_src1
    lda #>h_le
    sta fp_src1+1
    lda #<rd_le
    sta fp_src2
    lda #>rd_le
    sta fp_src2+1
    lda #<sum_le
    sta fp_dst
    lda #>sum_le
    sta fp_dst+1
    jsr fp_mod_add
    ; k_le = reverse(rfc_kout)
    lda #<rfc_kout
    sta fp_src1
    lda #>rfc_kout
    sta fp_src1+1
    lda #<k_le
    sta fp_dst
    lda #>k_le
    sta fp_dst+1
    jsr fp_reverse32
    ; kinv = k^-1 mod n -> fp_r0
    jsr ec_set_modn
    lda #<k_le
    sta fp_src1
    lda #>k_le
    sta fp_src1+1
    jsr fp_mod_inv
    bcc :+
    jmp @reject
:   ; kinv_le = fp_r0
    lda #<fp_r0
    sta srcp
    lda #>fp_r0
    sta srcp+1
    lda #<kinv_le
    sta dstp
    lda #>kinv_le
    sta dstp+1
    jsr copy32
    ; s_le = kinv * sum mod n
    lda #<kinv_le
    sta fp_src1
    lda #>kinv_le
    sta fp_src1+1
    lda #<sum_le
    sta fp_src2
    lda #>sum_le
    sta fp_src2+1
    lda #<s_le
    sta fp_dst
    lda #>s_le
    sta fp_dst+1
    jsr fp_mod_mul_n
    ; sig_s = reverse(s_le)
    lda #<s_le
    sta fp_src1
    lda #>s_le
    sta fp_src1+1
    lda #<sig_s
    sta fp_dst
    lda #>sig_s
    sta fp_dst+1
    jsr fp_reverse32
    ; s != 0
    lda #<sig_s
    sta srcp
    lda #>sig_s
    sta srcp+1
    jsr be32_is_zero
    bne :+
    jmp @reject
:

    ; low-S normalization: if s > n/2 then s = n - s
    lda #<sig_s
    sta srcp
    lda #>sig_s
    sta srcp+1
    jsr be32_gt_half
    bcc @done
    ldy #31
    sec
@sub_n:
    lda str_n256,y
    sbc sig_s,y
    sta sig_s,y
    dey
    bpl @sub_n

@done:
    ; ---- encode signature blob ----
    ; inner = mpint(r) || mpint(s)
    lda #<sig_inner
    sta wp
    lda #>sig_inner
    sta wp+1
    lda #<sig_r
    sta srcp
    lda #>sig_r
    sta srcp+1
    jsr w_mpint_be32
    lda #<sig_s
    sta srcp
    lda #>sig_s
    sta srcp+1
    jsr w_mpint_be32
    lda wp
    sec
    sbc #<sig_inner
    sta tmp16
    lda wp+1
    sbc #>sig_inner
    sta tmp16+1

    lda #<sig_blob
    sta wp
    lda #>sig_blob
    sta wp+1
    lda #<str_ecdsa_sha2
    sta srcp
    lda #>str_ecdsa_sha2
    sta srcp+1
    jsr w_cstr
    lda tmp16
    sta len16
    lda tmp16+1
    sta len16+1
    jsr w_len32
    lda #<sig_inner
    sta srcp
    lda #>sig_inner
    sta srcp+1
    lda tmp16
    sta len16
    lda tmp16+1
    sta len16+1
    jsr w_mem
    lda wp
    sec
    sbc #<sig_blob
    sta sig_blob_len
    lda wp+1
    sbc #>sig_blob
    sta sig_blob_len+1
    jsr wipe_secrets
    lda #AUTH_OK
    sta ssh_status
    clc
    rts

@reject:
    jsr drbg_reseed_reject
    jmp @candidate
@fail:
    jsr wipe_secrets
    lda #AUTH_ERR_SIGN
    sta ssh_status
    sec
    rts

; ---------------------------------------------------------------------------
; ssh_pubkey_build_request: signed SSH_MSG_USERAUTH_REQUEST in tx_buf/tx_len
;   in : session_id, auth_user (NUL-terminated), auth_priv, pubkey_blob
; ---------------------------------------------------------------------------
ssh_pubkey_build_request:
    ; ---- request prefix ----
    lda #<tx_buf
    sta wp
    lda #>tx_buf
    sta wp+1
    lda #SSH_MSG_USERAUTH_REQUEST
    jsr w_u8
    ; user name
    lda #<auth_user
    sta srcp
    lda #>auth_user
    sta srcp+1
    jsr cstr_len
    lda len16
    bne :+
    jmp @err
:   jsr w_str
    ; service "ssh-connection"
    lda #<str_ssh_connection
    sta srcp
    lda #>str_ssh_connection
    sta srcp+1
    jsr w_cstr
    ; method "publickey"
    lda #<str_publickey
    sta srcp
    lda #>str_publickey
    sta srcp+1
    jsr w_cstr
    ; boolean TRUE
    lda #1
    jsr w_u8
    ; public key algorithm
    lda #<str_ecdsa_sha2
    sta srcp
    lda #>str_ecdsa_sha2
    sta srcp+1
    jsr w_cstr
    ; public key blob
    lda #<pubkey_blob
    sta srcp
    lda #>pubkey_blob
    sta srcp+1
    lda pubkey_blob_len
    sta len16
    lda pubkey_blob_len+1
    sta len16+1
    jsr w_str

    ; req_len = wp - tx_buf
    lda wp
    sec
    sbc #<tx_buf
    sta req_len
    lda wp+1
    sbc #>tx_buf
    sta req_len+1

    ; ---- sign_buf = string(session_id) || request prefix ----
    lda #<sign_buf
    sta wp
    lda #>sign_buf
    sta wp+1
    lda #<session_id
    sta srcp
    lda #>session_id
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr w_str
    lda #<tx_buf
    sta srcp
    lda #>tx_buf
    sta srcp+1
    lda req_len
    sta len16
    lda req_len+1
    sta len16+1
    jsr w_mem
    ; sign_len = wp - sign_buf
    lda wp
    sec
    sbc #<sign_buf
    sta sign_len
    lda wp+1
    sbc #>sign_buf
    sta sign_len+1

    ; ---- sig_hash = SHA256(sign_buf) ----
    jsr sha256_init
    lda #<sign_buf
    sta sha2_src
    lda #>sign_buf
    sta sha2_src+1
    lda sign_len
    sta sha2_len
    lda sign_len+1
    sta sha2_len+1
    jsr sha256_update
    jsr sha256_final
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<sig_hash
    sta dstp
    lda #>sig_hash
    sta dstp+1
    jsr copy32

    ; ---- sign ----
    jsr ssh_pubkey_sign
    bcc :+
    jmp @err_sign
:

    ; ---- append string(sig_blob) ----
    lda #<tx_buf
    clc
    adc req_len
    sta wp
    lda #>tx_buf
    adc req_len+1
    sta wp+1
    lda #<sig_blob
    sta srcp
    lda #>sig_blob
    sta srcp+1
    lda sig_blob_len
    sta len16
    lda sig_blob_len+1
    sta len16+1
    jsr w_str
    ; tx_len = wp - tx_buf
    lda wp
    sec
    sbc #<tx_buf
    sta tx_len
    lda wp+1
    sbc #>tx_buf
    sta tx_len+1
    lda #AUTH_OK
    sta ssh_status
    clc
    rts
@err_sign:
    lda #AUTH_ERR_SIGN
    sta ssh_status
    sec
    rts
@err:
    lda #AUTH_ERR_WIRE
    sta ssh_status
    sec
    rts

; ---------------------------------------------------------------------------
; Secret hygiene
; ---------------------------------------------------------------------------
; zero_at: zero (X+1) bytes at (srcp)  (X=31 -> 32 bytes; X=127 -> 128)
zero_at:
    ldy #0
    lda #0
@l:
    sta (srcp),y
    iny
    dex
    bpl @l
    rts

; wipe_cmk: clear the comb's working scalar copy (cm_k, 32 bytes)
wipe_cmk:
    lda #<cm_k
    sta srcp
    lda #>cm_k
    sta srcp+1
    ldx #31
    jmp zero_at

; wipe_secrets: clear DRBG state, private scalar copies, HMAC key block and
; message staging after signing (and cm_k).
wipe_secrets:
    ldy #0
@tab:
    lda wipe_tab,y
    sta srcp
    lda wipe_tab+1,y
    sta srcp+1
    ora srcp
    beq @blocks
    tya
    pha
    ldx #31
    jsr zero_at
    pla
    tay
    iny
    iny
    bne @tab
@blocks:
    lda #<hm_kblk
    sta srcp
    lda #>hm_kblk
    sta srcp+1
    ldx #63
    jsr zero_at
    lda #<hm_msg
    sta srcp
    lda #>hm_msg
    sta srcp+1
    ldx #127
    jsr zero_at
    lda #<hm_inner
    sta srcp
    lda #>hm_inner
    sta srcp+1
    ldx #31
    jsr zero_at
    lda #<hm_out
    sta srcp
    lda #>hm_out
    sta srcp+1
    ldx #31
    jsr zero_at
    jmp wipe_cmk

.segment "PUB_RODATA"
wipe_tab:
    .word rfc_x, rfc_k, rfc_v, rfc_h1, rfc_kout
    .word d_le, k_le, kinv_le, h_le, sum_le, rd_le, r_le, s_le
    .word 0
