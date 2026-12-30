; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; crypto_test.s - vector-driven harness for the SSH crypto / KEX modules
;
; Runs under tools/emu6502 (or a real C64 with the vectors loaded into the
; APP buffers).  It exercises:
;   T1  SHA-256("abc")                       -> tout_sha
;   T2  X25519 base + shared (RFC 7748 §6.1) -> tout_xpub_a/b, tout_xshared
;   T3  ECDSA P-256 verify (valid + tampered) -> tout_verify1/2
;   T4  full KEX transcript: build/parse KEXINIT, ECDH init, ECDH reply,
;       host-key/signature verification, KDF -> tout_kex_status, tout_h, keys
;   T4b tampered host signature must fail with KEX_ERR_HOSTSIG -> tout_kex_bad
;   T5  public-key prepare + RFC 6979 ECDSA sign -> pubkey_blob,
;       tout_t5_r/s/sigblob, tout_auth_prep/sign
;   T6  signed SSH_MSG_USERAUTH_REQUEST over T4 session_id -> tx_buf/tx_len,
;       sig_hash, tout_auth_req
;   T7  invalid private keys (d=0, d=n) rejected -> tout_bad0/badn
;
; Vector inputs are injected by tests/test_crypto.py at the tin_* labels.
; The harness ends by writing $DFFF (halts tools/emu6502).
; ===========================================================================

.include "ssh_defs.inc"

.importzp wp, rp, rend, srcp, dstp, len16, val32, strp, strl
.importzp p1, p2, p3, mp_dst, i8, j8, tmp8, tmp16
.importzp inptr, inlen, tx_len, ssh_status, ssh_stage

.import w_u8, w_len32, w_str, w_cstr, w_mem, w_mpint_be32, w_mpint_le32
.import r_u8, r_u32, r_str, r_skip, r_mpint32, str_eq_cstr, r_namelist_has
.import mem_copy, cstr_len

.import sha256_init, sha256_update, sha256_final, sha256_digest
.importzp sha2_src, sha2_len

.import x25519_clamp, x25519_base, x25519_scalarmult
.import x25_scalar, x25_u, x25_result

.import mul_tables_init, ec_precompute_256, ecdsa_verify_256

.import ssh_kex_reset, ssh_kex_set_server_version
.import ssh_kex_build_kexinit, ssh_kex_parse_kexinit
.import ssh_kex_ecdh_prepare, ssh_kex_ecdh_init, ssh_kex_ecdh_reply
.import ssh_kex_build_newkeys
.import ssh_kex_derive_keys

.import tx_buf, ic_buf, ic_len, vs_buf, vs_len
.import qc_buf, qs_buf, k_secret, h_buf, session_id, kex_cookie, keys
.import verify_struct, kex_flags, kex_err, x25_priv_copy
.import str_ver_client, str_n256
.import auth_priv, pubkey_blob, sig_r, sig_s, sig_blob, sig_blob_len
.import ssh_pubkey_prepare, ssh_pubkey_sign, ssh_pubkey_build_request

.export tin_kexinit, tin_kexinit_len, tin_reply, tin_reply_len
.export qc_pre
.export tin_reply_bad, tin_reply_bad_len, tout_kex_bad
.export tin_vs, tin_vs_len, tin_xscalar_a, tin_xscalar_b, tin_verify
.export tout_sha, tout_xpub_a, tout_xpub_b, tout_xshared
.export tout_verify1, tout_verify2, tout_qc_init, tout_kex_status
.export tout_kex_err, tout_kex_final, tout_newkeys, tout_txlen
.export tout_auth_prep, tout_auth_sign, tout_auth_req, tout_bad0, tout_badn
.export tout_t5_r, tout_t5_s, tout_t5_sigblob, tout_t5_sigblen

.segment "APP"
tin_kexinit:      .res 1024
tin_kexinit_len:  .res 2
tin_reply:        .res 512
tin_reply_len:    .res 2
tin_reply_bad:    .res 512
tin_reply_bad_len: .res 2
tin_vs:           .res 255
tin_vs_len:       .res 2
tin_xscalar_a:    .res 32
tin_xscalar_b:    .res 32
qc_pre:           .res 32   ; Q_C precomputed by ssh_kex_ecdh_prepare
tin_verify:       .res 160
tout_sha:         .res 32
tout_xpub_a:      .res 32
tout_xpub_b:      .res 32
tout_xshared:     .res 32
tout_verify1:     .res 1
tout_verify2:     .res 1
tout_qc_init:     .res 40
tout_kex_status:  .res 1
tout_kex_err:     .res 1
tout_kex_final:   .res 1
tout_newkeys:     .res 1
tout_kex_bad:     .res 1
tout_txlen:       .res 2
tout_auth_prep:   .res 1
tout_auth_sign:   .res 1
tout_auth_req:    .res 1
tout_bad0:        .res 1
tout_badn:        .res 1
.align 32
tout_t5_r:        .res 32
tout_t5_s:        .res 32
tout_t5_sigblob:  .res 160
tout_t5_sigblen:  .res 2
t_sha_msg:        .byte "abc"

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

    ; bank out BASIC ROM so $A000-$BFFF is RAM (harmless in the emulator)
    lda $01
    and #$FE
    sta $01

    ; zero status bytes
    lda #0
    sta tout_verify1
    sta tout_verify2
    sta tout_kex_status
    sta tout_kex_err
    sta tout_kex_final
    sta tout_newkeys
    sta tout_kex_bad
    sta tout_auth_prep
    sta tout_auth_sign
    sta tout_auth_req
    sta tout_bad0
    sta tout_badn

    ; =====================================================================
    ; T1: SHA-256("abc")
    ; =====================================================================
    jsr sha256_init
    lda #<t_sha_msg
    sta sha2_src
    lda #>t_sha_msg
    sta sha2_src+1
    lda #3
    sta sha2_len
    lda #0
    sta sha2_len+1
    jsr sha256_update
    jsr sha256_final
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<tout_sha
    sta dstp
    lda #>tout_sha
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; =====================================================================
    ; Library initialization: quarter-square table + P-256 comb table
    ; =====================================================================
    jsr mul_tables_init
    jsr ec_precompute_256

    ; =====================================================================
    ; T2: X25519 (RFC 7748 §6.1)
    ; =====================================================================
    ; scalar a * basepoint -> xpub_a
    lda #<tin_xscalar_a
    sta srcp
    lda #>tin_xscalar_a
    sta srcp+1
    lda #<x25_scalar
    sta dstp
    lda #>x25_scalar
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    jsr x25519_base
    lda #<x25_result
    sta srcp
    lda #>x25_result
    sta srcp+1
    lda #<tout_xpub_a
    sta dstp
    lda #>tout_xpub_a
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; scalar b * basepoint -> xpub_b
    lda #<tin_xscalar_b
    sta srcp
    lda #>tin_xscalar_b
    sta srcp+1
    lda #<x25_scalar
    sta dstp
    lda #>x25_scalar
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    jsr x25519_base
    lda #<x25_result
    sta srcp
    lda #>x25_result
    sta srcp+1
    lda #<tout_xpub_b
    sta dstp
    lda #>tout_xpub_b
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; shared = X25519(b_clamped, xpub_a)
    lda #<tout_xpub_a
    sta srcp
    lda #>tout_xpub_a
    sta srcp+1
    lda #<x25_u
    sta dstp
    lda #>x25_u
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    jsr x25519_scalarmult
    lda #<x25_result
    sta srcp
    lda #>x25_result
    sta srcp+1
    lda #<tout_xshared
    sta dstp
    lda #>tout_xshared
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; =====================================================================
    ; T3: ECDSA P-256 verify (valid vector, then one bit flipped in r)
    ; =====================================================================
    lda #<tin_verify
    sta srcp
    lda #>tin_verify
    sta srcp+1
    lda #<verify_struct
    sta dstp
    lda #>verify_struct
    sta dstp+1
    lda #160
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    lda #<verify_struct
    ldx #>verify_struct
    jsr ecdsa_verify_256
    bcc @v1ok
    lda #1
    bne @v1st
@v1ok:
    lda #0
@v1st:
    sta tout_verify1

    ; tamper r bit 0
    lda verify_struct+31
    eor #$01
    sta verify_struct+31
    lda #<verify_struct
    ldx #>verify_struct
    jsr ecdsa_verify_256
    bcc @v2ok
    lda #1
    bne @v2st
@v2ok:
    lda #0
@v2st:
    sta tout_verify2

    ; =====================================================================
    ; T4: KEX transcript
    ; =====================================================================
    jsr ssh_kex_reset

    ; server version string (V_S)
    lda #<tin_vs
    sta inptr
    lda #>tin_vs
    sta inptr+1
    lda tin_vs_len
    sta inlen
    lda tin_vs_len+1
    sta inlen+1
    jsr ssh_kex_set_server_version

    ; client KEXINIT (cookie injected at kex_cookie)
    jsr ssh_kex_build_kexinit

    ; server KEXINIT
    lda #<tin_kexinit
    sta inptr
    lda #>tin_kexinit
    sta inptr+1
    lda tin_kexinit_len
    sta inlen
    lda tin_kexinit_len+1
    sta inlen+1
    jsr ssh_kex_parse_kexinit
    bcc :+
    jmp @kex_fail
:

    ; client ephemeral key: x25_priv_copy is injected directly by the runner.
    ; The client precomputes Q_C (ssh_kex_ecdh_prepare) before connecting;
    ; ssh_kex_ecdh_init then only copies it and builds ECDH_INIT.
    jsr ssh_kex_ecdh_prepare
    bcc :+
    jmp @kex_fail
:
    jsr ssh_kex_ecdh_init
    bcc :+
    jmp @kex_fail
:

    ; save the 37-byte ECDH_INIT payload for comparison
    lda #<tx_buf
    sta srcp
    lda #>tx_buf
    sta srcp+1
    lda #<tout_qc_init
    sta dstp
    lda #>tout_qc_init
    sta dstp+1
    lda #37
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    lda tx_len
    sta tout_txlen
    lda tx_len+1
    sta tout_txlen+1

    ; server ECDH_REPLY
    lda #<tin_reply
    sta inptr
    lda #>tin_reply
    sta inptr+1
    lda tin_reply_len
    sta inlen
    lda tin_reply_len+1
    sta inlen+1
    jsr ssh_kex_ecdh_reply
    bcs @kex_fail

    ; NEWKEYS payload
    jsr ssh_kex_build_newkeys
    lda tx_len
    cmp #1
    bne @kex_fail
    lda tx_buf
    cmp #SSH_MSG_NEWKEYS
    bne @kex_fail
    lda #1
    sta tout_newkeys

    ; KDF A..F
    jsr ssh_kex_derive_keys

    lda #KEX_OK
    sta tout_kex_status
    lda kex_err
    sta tout_kex_err
    lda #1
    sta tout_kex_final

    ; ---- T4b: a reply with a tampered host signature must be rejected ----
    ; ssh_kex_parse_kexinit (re)starts the exchange-hash stream
    ; (V_C || V_S || I_C || I_S): parse the server KEXINIT again so this
    ; reply is checked against a freshly computed H.
    lda #<tin_kexinit
    sta inptr
    lda #>tin_kexinit
    sta inptr+1
    lda tin_kexinit_len
    sta inlen
    lda tin_kexinit_len+1
    sta inlen+1
    jsr ssh_kex_parse_kexinit
    bcc :+
    jmp @kex_fail
:
    lda #<tin_reply_bad
    sta inptr
    lda #>tin_reply_bad
    sta inptr+1
    lda tin_reply_bad_len
    sta inlen
    lda tin_reply_bad_len+1
    sta inlen+1
    jsr ssh_kex_ecdh_reply
    bcc @t4b_accepted
    lda kex_err
    cmp #KEX_ERR_HOSTSIG
    bne @t4b_wrong
    lda #1
    bne @t4b_st
@t4b_accepted:
    lda #0
    bne @t4b_st
@t4b_wrong:
    lda #2
@t4b_st:
    sta tout_kex_bad
    jmp auth_tests

@kex_fail:
    lda #1
    sta tout_kex_status
    lda kex_err
    sta tout_kex_err
    lda #0
    sta tout_kex_final
    jmp finish

; =====================================================================
; T5/T6/T7: public-key auth
; =====================================================================
auth_tests:
    ; ---- T5: public key from injected auth_priv ----
    lda #<auth_priv
    sta srcp
    lda #>auth_priv
    sta srcp+1
    jsr ssh_pubkey_prepare
    bcc @prep_ok
    lda #1
    bne @prep_st
@prep_ok:
    lda #0
@prep_st:
    sta tout_auth_prep

    ; ---- T5: sign injected sig_hash ----
    jsr ssh_pubkey_sign
    bcc @sign_ok
    lda #1
    bne @sign_st
@sign_ok:
    lda #0
@sign_st:
    sta tout_auth_sign

    ; snapshot the T5 signature (T6 will sign a different hash)
    lda #<sig_r
    sta srcp
    lda #>sig_r
    sta srcp+1
    lda #<tout_t5_r
    sta dstp
    lda #>tout_t5_r
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    lda #<sig_s
    sta srcp
    lda #>sig_s
    sta srcp+1
    lda #<tout_t5_s
    sta dstp
    lda #>tout_t5_s
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    lda #<sig_blob
    sta srcp
    lda #>sig_blob
    sta srcp+1
    lda #<tout_t5_sigblob
    sta dstp
    lda #>tout_t5_sigblob
    sta dstp+1
    lda sig_blob_len
    sta tout_t5_sigblen
    sta len16
    lda sig_blob_len+1
    sta tout_t5_sigblen+1
    sta len16+1
    jsr mem_copy

    ; ---- T6: signed USERAUTH_REQUEST (uses T4 session_id) ----
    jsr ssh_pubkey_build_request
    bcc @req_ok
    lda #1
    bne @req_st
@req_ok:
    lda #0
@req_st:
    sta tout_auth_req

    ; ---- T7: reject d = 0 and d = n ----
    ldy #31
    lda #0
@z0:
    sta auth_priv,y
    dey
    bpl @z0
    jsr ssh_pubkey_prepare
    bcc @bad0_ok
    lda #1
    bne @bad0_st
@bad0_ok:
    lda #0
@bad0_st:
    sta tout_bad0

    ldy #0
@cpn:
    lda str_n256,y
    sta auth_priv,y
    iny
    cpy #32
    bne @cpn
    jsr ssh_pubkey_prepare
    bcc @badn_ok
    lda #1
    bne @badn_st
@badn_ok:
    lda #0
@badn_st:
    sta tout_badn

finish:
    lda #0
    ldx #$FF
    txs
    ; halt sentinel for tools/emu6502
    sta $DFFF
@idle:
    jmp @idle
