; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_kex.s - SSH-2 key exchange (curve25519-sha256) and host-key verify
;
; Implements the client side of the KEX transcript for the V1 profile:
;   kex          : curve25519-sha256 / curve25519-sha256@libssh.org
;   host key     : ecdsa-sha2-nistp256 (verified with c64-nist-curves)
;   exchange hash: SHA-256 over V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K
;                  streamed: ssh_kex_parse_kexinit absorbs V_C, V_S, I_C and
;                  the server KEXINIT (I_S) straight from the received packet
;                  (no copy, no size cap), and ssh_kex_ecdh_reply continues
;                  the same SHA-256 stream with K_S, Q_C, Q_S and K.
;   KDF          : RFC 4253 §7.2 expansion (letters A..F, 64 bytes each)
;   strict KEX   : recognized from the server name-list (kex-strict-s-v00)
;
; Outbound payloads are built in tx_buf with tx_len.  Inbound payloads are
; pointed to by inptr/inlen.  Status codes are in kex_err (KEX_* equates).
;
; Entry points:
;   ssh_kex_reset              clear per-connection state
;   ssh_kex_set_server_version copy V_S (inptr/inlen) into vs_buf/vs_len
;   ssh_kex_build_kexinit      -> tx_buf: SSH_MSG_KEXINIT, saved as I_C
;   ssh_kex_parse_kexinit      in: server KEXINIT payload, saved as I_S
;   ssh_kex_ecdh_prepare       in: x25_priv_copy; -> qc_pre (Q_C), before net_open
;   ssh_kex_ecdh_init          in: qc_pre; -> tx_buf: SSH_MSG_KEX_ECDH_INIT
;   ssh_kex_ecdh_reply         in: SSH_MSG_KEX_ECDH_REPLY payload; computes K, H,
;                              session_id, verifies the host signature
;   ssh_kex_build_newkeys      -> tx_buf: SSH_MSG_NEWKEYS
;   ssh_kex_derive_keys        derive keys[0..5] (A..F), 64 bytes each
;   ssh_kex_derive_transport_keys
;                              compact production layout: C/D only, 64 bytes each
; ===========================================================================

.include "ssh_defs.inc"

.importzp wp, rp, rend, srcp, dstp, len16, val32, strp, strl
.importzp p1, p2, p3, mp_dst, nl_p, nl_l, i8, tmp8, tmp16
.importzp inptr, inlen, tx_len, ssh_status, ssh_stage

.import w_u8, w_len32, w_str, w_cstr, w_mem, w_mpint_be32, w_mpint_le32
.import r_u8, r_u32, r_str, r_skip, r_mpint32, str_eq_cstr, r_namelist_has
.import mem_copy, cstr_len

.import sha256_init, sha256_update, sha256_final, sha256_digest
.importzp sha2_src, sha2_len

.import x25519_base, x25519_scalarmult
.import x25_scalar, x25_u, x25_result
.import ecdsa_verify_256

.import tx_buf, ic_buf, ic_len, vs_buf, vs_len
.import ks_buf, ks_len, sig_buf, sig_len, qc_buf, qs_buf, qc_pre
.import k_secret, h_buf, session_id, kex_cookie, keys
.import verify_struct, kex_flags, kex_err, x25_priv_copy
.import mp_be, hash4, k_mpint, k_mpint_len, kdf_letter
.import kdf_dst, kdf_len

.import str_ver_client, str_kex_curve25519, str_kex_curve25519_libssh
.import str_hostkey_ecdsa, str_nistp256, str_ecdsa_sha2
.import str_cipher_chacha, str_none, str_strict_kex_s
.import str_kex_algs, str_hostkey_algs, str_ciphers, str_macs, str_comp

.export ssh_kex_reset, ssh_kex_set_server_version, ssh_kex_ecdh_prepare
.export ssh_kex_build_kexinit, ssh_kex_parse_kexinit
.export ssh_kex_ecdh_init, ssh_kex_ecdh_reply, ssh_kex_build_newkeys
.export ssh_kex_derive_keys, ssh_kex_derive_transport_keys, ssh_kdf

.segment "CODE"

; ---------------------------------------------------------------------------
; small local helpers
; ---------------------------------------------------------------------------

; kex_hash_bytes: absorb len16 bytes at srcp into the current SHA-256 stream
kex_hash_bytes:
    lda srcp
    sta sha2_src
    lda srcp+1
    sta sha2_src+1
    lda len16
    sta sha2_len
    lda len16+1
    sta sha2_len+1
    jmp sha256_update

; kex_hash_str: absorb uint32(len16) || data(srcp) into the hash stream
kex_hash_str:
    lda srcp
    sta p1
    lda srcp+1
    sta p1+1
    lda len16
    sta p2
    lda len16+1
    sta p2+1
    lda len16+1
    sta hash4+2
    lda len16
    sta hash4+3
    lda #0
    sta hash4+0
    sta hash4+1
    lda #<hash4
    sta srcp
    lda #>hash4
    sta srcp+1
    lda #4
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    lda p1
    sta srcp
    lda p1+1
    sta srcp+1
    lda p2
    sta len16
    lda p2+1
    sta len16+1
    jmp kex_hash_bytes

; kex_nl_token: check name-list saved in nl_p/nl_l for token at srcp; Z=1 = yes
kex_nl_token:
    lda nl_p
    sta strp
    lda nl_p+1
    sta strp+1
    lda nl_l
    sta strl
    lda nl_l+1
    sta strl+1
    jmp r_namelist_has

; kex_nl_first lives in its own segment (KEX_HIGH) so the client can park
; it in the 38-byte alignment hole at $4DE0 in HIGH: BANK (CODE) is full.
.segment "KEX_HIGH"
; kex_nl_first: is the FIRST token of the name-list saved in nl_p/nl_l
; equal to the NUL-terminated string at (srcp)?  Z=1 = yes.
; Used for RFC 4253 7.1 guess checking: the server's guess is its first
; kex algorithm and its first host-key algorithm.  srcp must point at the
; algorithm name just matched by kex_nl_token (r_namelist_has preserves
; srcp).  Only name-lists shorter than 256 bytes are checked (every real
; kex/host-key name-list and every name we offer is); a longer list is
; reported as "not the first token", which at worst makes the client
; treat the guess as wrong and skip one packet.
kex_nl_first:
    lda nl_l+1
    bne @no
    ldy #0
@loop:
    lda (nl_p),y
    cmp #','
    beq @end
    cmp (srcp),y
    bne @no
    iny
    cpy nl_l
    bcc @loop
@end:
    lda (srcp),y           ; the name must end exactly here too
    bne @no
    lda #0                 ; Z=1: first token matches
    rts
@no:
    lda #1                 ; Z=0: no match
    rts
.segment "CODE"

; kex_save_nl: save current strp/strl slice into nl_p/nl_l
kex_save_nl:
    lda strp
    sta nl_p
    lda strp+1
    sta nl_p+1
    lda strl
    sta nl_l
    lda strl+1
    sta nl_l+1
    rts

; kex_wire_fail: set KEX_ERR_WIRE and return C=1
kex_wire_fail:
    lda #KEX_ERR_WIRE
    sta kex_err
    sec
    rts

; kex_alg_fail: set KEX_ERR_ALG and return C=1
kex_alg_fail:
    lda #KEX_ERR_ALG
    sta kex_err
    sec
    rts

; ---------------------------------------------------------------------------
; ssh_kex_reset
; ---------------------------------------------------------------------------
ssh_kex_reset:
    lda #0
    sta ssh_stage
    sta kex_flags
    sta kex_err
    sta ic_len
    sta ic_len+1
    ; NOTE: vs_buf/vs_len (V_S) are set by ssh_kex_set_server_version before
    ; kex_phase and are still needed for the exchange hash H, so they are
    ; deliberately not cleared here.
    sta tx_len
    sta tx_len+1
    rts

; ---------------------------------------------------------------------------
; ssh_kex_set_server_version: copy inptr/inlen (no CRLF) -> vs_buf/vs_len
; ---------------------------------------------------------------------------
ssh_kex_set_server_version:
    lda inlen+1
    bne @too_long
    lda inlen
    cmp #0                 ; 0-length rejected
    beq @too_long
    cmp #VS_BUF_CAP
    bcs @too_long
    sta vs_len
    lda #0
    sta vs_len+1
    lda inptr
    sta srcp
    lda inptr+1
    sta srcp+1
    lda #<vs_buf
    sta dstp
    lda #>vs_buf
    sta dstp+1
    lda inlen
    sta len16
    jsr mem_copy
    clc
    rts
@too_long:
    sec
    rts
VS_BUF_CAP = 128

; ---------------------------------------------------------------------------
; ssh_kex_build_kexinit
; Builds the client KEXINIT payload in ic_buf, copies it to tx_buf.
; ---------------------------------------------------------------------------
ssh_kex_build_kexinit:
    lda #<ic_buf
    sta wp
    lda #>ic_buf
    sta wp+1
    lda #SSH_MSG_KEXINIT
    jsr w_u8

    ; 16-byte cookie
    lda #<kex_cookie
    sta srcp
    lda #>kex_cookie
    sta srcp+1
    lda #SSH_COOKIE_LEN
    sta len16
    lda #0
    sta len16+1
    jsr w_mem

    ; kex_algorithms
    lda #<str_kex_algs
    sta srcp
    lda #>str_kex_algs
    sta srcp+1
    jsr w_cstr
    ; server_host_key_algorithms
    lda #<str_hostkey_algs
    sta srcp
    lda #>str_hostkey_algs
    sta srcp+1
    jsr w_cstr
    ; encryption_algorithms_client_to_server
    lda #<str_ciphers
    sta srcp
    lda #>str_ciphers
    sta srcp+1
    jsr w_cstr
    ; encryption_algorithms_server_to_client
    lda #<str_ciphers
    sta srcp
    lda #>str_ciphers
    sta srcp+1
    jsr w_cstr
    ; mac_algorithms_client_to_server
    lda #<str_macs
    sta srcp
    lda #>str_macs
    sta srcp+1
    jsr w_cstr
    ; mac_algorithms_server_to_client
    lda #<str_macs
    sta srcp
    lda #>str_macs
    sta srcp+1
    jsr w_cstr
    ; compression_algorithms_client_to_server
    lda #<str_comp
    sta srcp
    lda #>str_comp
    sta srcp+1
    jsr w_cstr
    ; compression_algorithms_server_to_client
    lda #<str_comp
    sta srcp
    lda #>str_comp
    sta srcp+1
    jsr w_cstr
    ; languages_c2s: empty
    lda #0
    sta len16
    sta len16+1
    jsr w_len32
    ; languages_s2c: empty
    jsr w_len32
    ; first_kex_packet_follows = FALSE
    lda #0
    jsr w_u8
    ; reserved uint32 = 0
    jsr w_len32

    ; ic_len = wp - ic_buf
    lda wp
    sec
    sbc #<ic_buf
    sta ic_len
    lda wp+1
    sbc #>ic_buf
    sta ic_len+1

    ; copy to tx_buf and set tx_len
    lda #<ic_buf
    sta srcp
    lda #>ic_buf
    sta srcp+1
    lda #<tx_buf
    sta dstp
    lda #>tx_buf
    sta dstp+1
    lda ic_len
    sta len16
    lda ic_len+1
    sta len16+1
    jsr mem_copy
    lda ic_len
    sta tx_len
    lda ic_len+1
    sta tx_len+1
    clc
    rts

; ---------------------------------------------------------------------------
; ssh_kex_parse_kexinit
; in: inptr/inlen = server KEXINIT payload.  Saves I_S, negotiates algorithms.
; out: C=0 ok (kex_err=KEX_OK), C=1 failure (kex_err set)
;      kex_flags bit0 = strict kex acknowledged by server
;      kex_flags bit1 = server's first kex algorithm is the negotiated one
;      kex_flags bit2 = server's first host-key algorithm is the negotiated one
;      kex_flags bit3 = first_kex_packet_follows with a wrong guess: the next
;                       packet the server sends must be ignored (RFC 4253 7.1)
; ---------------------------------------------------------------------------
ssh_kex_parse_kexinit:
    lda #0
    sta kex_flags
    ; --- begin the exchange hash stream: V_C || V_S || I_C || I_S ---------
    ; I_S is absorbed straight from the received packet: there is no copy
    ; buffer and therefore no KEXINIT size cap beyond the transport's
    ; RX_MAX_PLEN (a stock OpenSSH 10.x KEXINIT is > 1024 bytes).
    ; ssh_kex_ecdh_reply continues this same SHA-256 stream.
    jsr sha256_init
    lda #<str_ver_client     ; V_C
    sta srcp
    lda #>str_ver_client
    sta srcp+1
    jsr cstr_len
    jsr kex_hash_str
    lda #<vs_buf             ; V_S
    sta srcp
    lda #>vs_buf
    sta srcp+1
    lda vs_len
    sta len16
    lda vs_len+1
    sta len16+1
    jsr kex_hash_str
    lda #<ic_buf             ; I_C
    sta srcp
    lda #>ic_buf
    sta srcp+1
    lda ic_len
    sta len16
    lda ic_len+1
    sta len16+1
    jsr kex_hash_str
    lda inptr                ; I_S (the packet payload, in place)
    sta srcp
    lda inptr+1
    sta srcp+1
    lda inlen
    sta len16
    lda inlen+1
    sta len16+1
    jsr kex_hash_str

    ; reader bounds
    lda inptr
    sta rp
    lda inptr+1
    sta rp+1
    lda inptr
    clc
    adc inlen
    sta rend
    lda inptr+1
    adc inlen+1
    sta rend+1
    bcc :+
    jmp @bad
:

    jsr r_u8                ; message number
    bcc :+
    jmp @bad
:
    cmp #SSH_MSG_KEXINIT
    beq :+
    jmp @bad
:

    lda #SSH_COOKIE_LEN
    sta len16
    lda #0
    sta len16+1
    jsr r_skip
    bcc :+
    jmp @bad
:

    ; --- 1. kex algorithms: curve25519-sha256[ @libssh.org] + strict/ext ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr kex_save_nl
    lda #<str_kex_curve25519
    sta srcp
    lda #>str_kex_curve25519
    sta srcp+1
    jsr kex_nl_token
    beq @kex_found
    lda #<str_kex_curve25519_libssh
    sta srcp
    lda #>str_kex_curve25519_libssh
    sta srcp+1
    jsr kex_nl_token
    beq :+
    jmp @alg_bad
:
@kex_found:
    ; RFC 4253 7.1: the server's guess (its first kex algorithm) is correct
    ; only if it is the algorithm we just negotiated (srcp still points at
    ; the matched name).  kex_flags bit1 = kex guess matches.
    jsr kex_nl_first
    bne :+
    lda kex_flags
    ora #2
    sta kex_flags
:
    ; strict kex marker (optional but recorded)
    lda #<str_strict_kex_s
    sta srcp
    lda #>str_strict_kex_s
    sta srcp+1
    jsr kex_nl_token
    bne @no_strict
    lda kex_flags          ; keep bit1 (kex guess) set above
    ora #1
    sta kex_flags
@no_strict:

    ; --- 2. server host key algorithm: ecdsa-sha2-nistp256 ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr kex_save_nl
    lda #<str_hostkey_ecdsa
    sta srcp
    lda #>str_hostkey_ecdsa
    sta srcp+1
    jsr kex_nl_token
    beq :+
    jmp @alg_bad
:
    ; kex_flags bit2 = the server's first host-key algorithm is the
    ; negotiated one (ecdsa-sha2-nistp256); srcp still points at the name
    jsr kex_nl_first
    bne :+
    lda kex_flags
    ora #4
    sta kex_flags
:

    ; --- 3. encryption c2s: chacha20-poly1305@openssh.com ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr kex_save_nl
    lda #<str_cipher_chacha
    sta srcp
    lda #>str_cipher_chacha
    sta srcp+1
    jsr kex_nl_token
    beq :+
    jmp @alg_bad
:

    ; --- 4. encryption s2c: chacha20-poly1305@openssh.com ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr kex_save_nl
    lda #<str_cipher_chacha
    sta srcp
    lda #>str_cipher_chacha
    sta srcp+1
    jsr kex_nl_token
    beq :+
    jmp @alg_bad
:

    ; --- 5,6. MAC name-lists: ignored for the AEAD cipher ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr r_str
    bcc :+
    jmp @bad
:

    ; --- 7. compression c2s: none ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr kex_save_nl
    lda #<str_none
    sta srcp
    lda #>str_none
    sta srcp+1
    jsr kex_nl_token
    beq :+
    jmp @alg_bad
:

    ; --- 8. compression s2c: none ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr kex_save_nl
    lda #<str_none
    sta srcp
    lda #>str_none
    sta srcp+1
    jsr kex_nl_token
    beq :+
    jmp @alg_bad
:

    ; --- 9,10. language lists ---
    jsr r_str
    bcc :+
    jmp @bad
:
    jsr r_str
    bcc :+
    jmp @bad
:

    ; first_kex_packet_follows (boolean) + reserved uint32
    jsr r_u8
    bcc :+
    jmp @bad
:
    ; RFC 4253 7.1: when first_kex_packet_follows is TRUE and the server's
    ; guessed kex or host-key algorithm is not the negotiated one, the
    ; packet the server sends next is a wrong guess and must be silently
    ; ignored.  Record that in kex_flags bit3 (kex_phase drops one packet).
    ; (A server that negotiates OpenSSH's strict KEX never sets this: that
    ; extension forbids guessed packets; the skip path is for plain
    ; RFC 4253 servers and for a server that guessed a different method.)
    cmp #0                 ; (r_u8 leaves Z from inc rp, not from A)
    beq @no_follows        ; FALSE: nothing follows
    lda kex_flags
    and #6                 ; bit1 (kex) and bit2 (host key) both set?
    cmp #6
    beq @no_follows        ; guess correct: the next packet is the real one
    lda kex_flags
    ora #8
    sta kex_flags
@no_follows:
    lda #4
    sta len16
    lda #0
    sta len16+1
    jsr r_skip
    bcc :+
    jmp @bad
:

    ; no trailing bytes
    lda rp+1
    cmp rend+1
    beq :+
    jmp @bad
:
    lda rp
    cmp rend
    beq :+
    jmp @bad
:

    lda #KEX_OK
    sta kex_err
    clc
    rts
@alg_bad:
    jmp kex_alg_fail
@bad:
    jmp kex_wire_fail

; ---------------------------------------------------------------------------
; ssh_kex_ecdh_prepare
; in: x25_priv_copy (32 raw bytes, fresh from rng_fill)
; out: qc_pre = Q_C = X25519(priv, 9); x25_scalar clamped for the shared
;      secret step; C=0 ok, C=1 all-zero Q_C (KEX_ERR_SHARED)
; Called BEFORE net_open: the base-point scalar multiplication costs ~7 s at
; 64 MHz, and a server with a short LoginGraceTime (e.g. 20 s) closes the
; connection if authentication has not completed in time, so the work is done
; before the TCP connection exists and does not count against that window.
; ---------------------------------------------------------------------------
ssh_kex_ecdh_prepare:
    ; copy raw private scalar into the library's x25_scalar buffer
    lda #<x25_priv_copy
    sta srcp
    lda #>x25_priv_copy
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

    jsr x25519_base       ; clamps x25_scalar, x25_result = Q_C (32 BE-LE bytes)
    ; full all-zero check (RFC 7748)
    lda #0
    ldy #31
@chk:
    ora x25_result,y
    dey
    bpl @chk
    bne @ok
    lda #KEX_ERR_SHARED
    sta kex_err
    sec
    rts
@ok:
    lda #<x25_result
    sta srcp
    lda #>x25_result
    sta srcp+1
    lda #<qc_pre
    sta dstp
    lda #>qc_pre
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    clc
    rts

; ---------------------------------------------------------------------------
; ssh_kex_ecdh_init
; in: qc_pre (computed before the TCP connection by ssh_kex_ecdh_prepare)
; out: tx_buf = SSH_MSG_KEX_ECDH_INIT || string Q_C; tx_len = 37;
;      qc_buf = Q_C (for the exchange hash H).
; ---------------------------------------------------------------------------
ssh_kex_ecdh_init:
    ; qc_buf = qc_pre
    lda #<qc_pre
    sta srcp
    lda #>qc_pre
    sta srcp+1
    lda #<qc_buf
    sta dstp
    lda #>qc_buf
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; an all-zero Q_C must be rejected (RFC 7748); prepare already checked
    ; it, this keeps the KEX failure path (C=1 -> result 4) identical
    lda #0
    ldy #31
@qchk:
    ora qc_buf,y
    dey
    bpl @qchk
    bne @qok
    lda #KEX_ERR_SHARED
    sta kex_err
    sec
    rts
@qok:
    ; build payload: byte 30 || string Q_C (32)
    lda #<tx_buf
    sta wp
    lda #>tx_buf
    sta wp+1
    lda #SSH_MSG_KEX_ECDH_INIT
    jsr w_u8
    lda #<qc_buf
    sta srcp
    lda #>qc_buf
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr w_str
    lda wp
    sec
    sbc #<tx_buf
    sta tx_len
    lda wp+1
    sbc #>tx_buf
    sta tx_len+1
    lda #KEX_OK
    sta kex_err
    clc
    rts

; ---------------------------------------------------------------------------
; ssh_kex_ecdh_reply
; in: inptr/inlen = SSH_MSG_KEX_ECDH_REPLY payload
;     x25_scalar (clamped), x25_priv_copy, qc_buf, and the SHA-256 stream
;     started by ssh_kex_parse_kexinit (V_C || V_S || I_C || I_S)
; out: qs_buf, k_secret, k_mpint, h_buf, session_id (first KEX only),
;      kex_err = KEX_OK on success (host signature verified).
; ---------------------------------------------------------------------------
ssh_kex_ecdh_reply:
    ; --- parse the reply payload ---
    lda inptr
    sta rp
    lda inptr+1
    sta rp+1
    lda inptr
    clc
    adc inlen
    sta rend
    lda inptr+1
    adc inlen+1
    sta rend+1
    bcc :+
    jmp @wire
:
    jsr r_u8
    bcc :+
    jmp @wire
:
    cmp #SSH_MSG_KEX_ECDH_REPLY
    beq :+
    jmp @wire
:

    ; K_S
    jsr r_str
    bcc :+
    jmp @wire
:
    lda strl+1
    beq :+
    jmp @wire
:
    lda strl
    bne :+
    jmp @wire               ; 1..127 bytes (ks_buf holds 128)
:
    cmp #128
    bcc :+
    jmp @wire
:
    sta ks_len
    lda #0
    sta ks_len+1
    lda strp
    sta srcp
    lda strp+1
    sta srcp+1
    lda #<ks_buf
    sta dstp
    lda #>ks_buf
    sta dstp+1
    lda ks_len
    sta len16
    jsr mem_copy

    ; Q_S: must be exactly 32 bytes
    jsr r_str
    bcc :+
    jmp @wire
:
    lda strl+1
    beq :+
    jmp @wire
:
    lda strl
    cmp #32
    beq :+
    jmp @wire
:
    lda strp
    sta srcp
    lda strp+1
    sta srcp+1
    lda #<qs_buf
    sta dstp
    lda #>qs_buf
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; host signature blob
    jsr r_str
    bcc :+
    jmp @wire
:
    lda strl+1
    beq :+
    jmp @wire
:
    lda strl
    bne :+
    jmp @wire
:
    cmp #SSH_SIG_MAX
    bcc :+
    jmp @wire
:
    sta sig_len
    lda #0
    sta sig_len+1
    lda strp
    sta srcp
    lda strp+1
    sta srcp+1
    lda #<sig_buf
    sta dstp
    lda #>sig_buf
    sta dstp+1
    lda sig_len
    sta len16
    jsr mem_copy

    ; no trailing bytes
    lda rp+1
    cmp rend+1
    beq :+
    jmp @wire
:
    lda rp
    cmp rend
    beq :+
    jmp @wire
:

    ; --- shared secret K = X25519(x25_scalar, Q_S) ---
    lda #<qs_buf
    sta srcp
    lda #>qs_buf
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
    ; all-zero shared secret must be rejected (RFC 8731)
    lda #0
    ldy #31
@kchk:
    ora x25_result,y
    dey
    bpl @kchk
    bne @shared_ok
    lda #KEX_ERR_SHARED
    sta kex_err
    sec
    rts
@shared_ok:
    lda #<x25_result
    sta srcp
    lda #>x25_result
    sta srcp+1
    lda #<k_secret
    sta dstp
    lda #>k_secret
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; --- K as SSH mpint into k_mpint ---
    ; RFC 8731 3.1: the 32 raw X25519 output bytes are reinterpreted as an
    ; unsigned big-endian integer and encoded as an mpint (no byte reversal:
    ; the little-endian value is NOT converted to its mathematical integer).
    lda #<k_mpint
    sta wp
    lda #>k_mpint
    sta wp+1
    lda #<k_secret
    sta srcp
    lda #>k_secret
    sta srcp+1
    jsr w_mpint_be32
    lda wp
    sec
    sbc #<k_mpint
    sta k_mpint_len
    lda wp+1
    sbc #>k_mpint
    sta k_mpint_len+1

    ; --- finish the exchange hash H = SHA256(V_C || V_S || I_C || I_S ||
    ;     K_S || Q_C || Q_S || K).  V_C, V_S, I_C and I_S were absorbed by
    ;     ssh_kex_parse_kexinit; continue that stream with K_S onwards.
    ; K_S
    lda #<ks_buf
    sta srcp
    lda #>ks_buf
    sta srcp+1
    lda ks_len
    sta len16
    lda ks_len+1
    sta len16+1
    jsr kex_hash_str

    ; Q_C
    lda #<qc_buf
    sta srcp
    lda #>qc_buf
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_str

    ; Q_S
    lda #<qs_buf
    sta srcp
    lda #>qs_buf
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_str

    ; K (encoded as an SSH mpint: the 4-byte length is already part of the
    ; encoding, so absorb the mpint bytes directly, not as a nested string)
    lda #<k_mpint
    sta srcp
    lda #>k_mpint
    sta srcp+1
    lda k_mpint_len
    sta len16
    lda k_mpint_len+1
    sta len16+1
    jsr kex_hash_bytes

    jsr sha256_final
    ; h_buf = sha256_digest
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<h_buf
    sta dstp
    lda #>h_buf
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; session_id = H on the first KEX only
    lda ssh_stage
    and #$01
    bne @have_sid
    lda #<h_buf
    sta srcp
    lda #>h_buf
    sta srcp+1
    lda #<session_id
    sta dstp
    lda #>session_id
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    lda ssh_stage
    ora #$01
    sta ssh_stage
@have_sid:

    ; --- host key blob: string "ecdsa-sha2-nistp256" || string "nistp256"
    ;     || string Q (0x04 || X || Y) ---
    lda #<ks_buf
    sta rp
    lda #>ks_buf
    sta rp+1
    lda #<ks_buf
    clc
    adc ks_len
    sta rend
    lda #>ks_buf
    adc ks_len+1
    sta rend+1

    jsr r_str
    bcc :+
    jmp @hostkey_bad
:
    lda #<str_ecdsa_sha2
    sta srcp
    lda #>str_ecdsa_sha2
    sta srcp+1
    jsr str_eq_cstr
    beq :+
    jmp @hostkey_bad
:

    jsr r_str
    bcc :+
    jmp @hostkey_bad
:
    lda #<str_nistp256
    sta srcp
    lda #>str_nistp256
    sta srcp+1
    jsr str_eq_cstr
    beq :+
    jmp @hostkey_bad
:

    jsr r_str
    bcc :+
    jmp @hostkey_bad
:
    lda strl+1
    beq :+
    jmp @hostkey_bad
:
    lda strl
    cmp #65
    beq :+
    jmp @hostkey_bad
:
    ldy #0
    lda (strp),y
    cmp #$04
    beq :+
    jmp @hostkey_bad
:
    ; Qx = bytes 1..32
    lda strp
    clc
    adc #1
    sta srcp
    lda strp+1
    adc #0
    sta srcp+1
    lda #<(verify_struct+96)
    sta dstp
    lda #>(verify_struct+96)
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    ; Qy = bytes 33..64
    lda strp
    clc
    adc #33
    sta srcp
    lda strp+1
    adc #0
    sta srcp+1
    lda #<(verify_struct+128)
    sta dstp
    lda #>(verify_struct+128)
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; no trailing bytes in K_S
    lda rp+1
    cmp rend+1
    beq :+
    jmp @hostkey_bad
:
    lda rp
    cmp rend
    beq :+
    jmp @hostkey_bad
:

    ; --- signature blob: string "ecdsa-sha2-nistp256" || string (mpint r || mpint s)
    lda #<sig_buf
    sta rp
    lda #>sig_buf
    sta rp+1
    lda #<sig_buf
    clc
    adc sig_len
    sta rend
    lda #>sig_buf
    adc sig_len+1
    sta rend+1

    jsr r_str
    bcc :+
    jmp @hostkey_bad
:
    lda #<str_ecdsa_sha2
    sta srcp
    lda #>str_ecdsa_sha2
    sta srcp+1
    jsr str_eq_cstr
    beq :+
    jmp @hostkey_bad
:

    jsr r_str
    bcc :+
    jmp @hostkey_bad
:
    ; inner: r, s mpints
    lda strp
    sta rp
    lda strp+1
    sta rp+1
    lda strp
    clc
    adc strl
    sta rend
    lda strp+1
    adc strl+1
    sta rend+1

    lda #<verify_struct
    sta mp_dst
    lda #>verify_struct
    sta mp_dst+1
    jsr r_mpint32
    bcc :+
    jmp @mpint_bad
:
    lda #<(verify_struct+32)
    sta mp_dst
    lda #>(verify_struct+32)
    sta mp_dst+1
    jsr r_mpint32
    bcc :+
    jmp @mpint_bad
:
    lda rp+1
    cmp rend+1
    beq :+
    jmp @hostkey_bad
:
    lda rp
    cmp rend
    beq :+
    jmp @hostkey_bad
:

    ; --- SHA256(H) goes in verify_struct+64 ---
    jsr sha256_init
    lda #<h_buf
    sta srcp
    lda #>h_buf
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    jsr sha256_final
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<(verify_struct+64)
    sta dstp
    lda #>(verify_struct+64)
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy

    ; --- verify with c64-nist-curves (C=0 valid) ---
    lda #<verify_struct
    ldx #>verify_struct
    jsr ecdsa_verify_256
    bcc :+
    jmp @sig_bad
:

    lda #KEX_OK
    sta kex_err
    clc
    rts

@hostkey_bad:
    lda #KEX_ERR_HOSTKEY
    sta kex_err
    sec
    rts
@sig_bad:
    lda #KEX_ERR_HOSTSIG
    sta kex_err
    sec
    rts
@mpint_bad:
    lda #KEX_ERR_MPINT
    sta kex_err
    sec
    rts
@wire:
    jmp kex_wire_fail

; ---------------------------------------------------------------------------
; ssh_kex_build_newkeys: tx_buf = [SSH_MSG_NEWKEYS]
; ---------------------------------------------------------------------------
ssh_kex_build_newkeys:
    lda #<tx_buf
    sta wp
    lda #>tx_buf
    sta wp+1
    lda #SSH_MSG_NEWKEYS
    jsr w_u8
    lda #1
    sta tx_len
    lda #0
    sta tx_len+1
    clc
    rts

; ---------------------------------------------------------------------------
; ssh_kdf: RFC 4253 §7.2 key derivation
;   in : A = letter ('A'..'F'), kdf_dst = output pointer, kdf_len = 32 or 64
;   out: kdf_len bytes at (kdf_dst)
;   block_n = SHA256(K_mpint || H || (letter || session_id for n=1) or K_{n-1})
; ---------------------------------------------------------------------------
ssh_kdf:
    sta kdf_letter
    lda kdf_dst
    sta p3
    lda kdf_dst+1
    sta p3+1

    ; ---- block 1: SHA256(K || H || letter || session_id) ----
    jsr sha256_init
    lda #<k_mpint
    sta srcp
    lda #>k_mpint
    sta srcp+1
    lda k_mpint_len
    sta len16
    lda k_mpint_len+1
    sta len16+1
    jsr kex_hash_bytes
    lda #<h_buf
    sta srcp
    lda #>h_buf
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    lda #<kdf_letter
    sta srcp
    lda #>kdf_letter
    sta srcp+1
    lda #1
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    lda #<session_id
    sta srcp
    lda #>session_id
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    jsr sha256_final
    ; copy digest to (p3)
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda p3
    sta dstp
    lda p3+1
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    ; advance p3 by 32
    lda p3
    clc
    adc #32
    sta p3
    lda p3+1
    adc #0
    sta p3+1

    ; ---- block 2 if kdf_len > 32: SHA256(K || H || K1) ----
    lda kdf_len
    cmp #33
    bcc @done
    jsr sha256_init
    lda #<k_mpint
    sta srcp
    lda #>k_mpint
    sta srcp+1
    lda k_mpint_len
    sta len16
    lda k_mpint_len+1
    sta len16+1
    jsr kex_hash_bytes
    lda #<h_buf
    sta srcp
    lda #>h_buf
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    ; previous 32 bytes at p3-32
    lda p3
    sec
    sbc #32
    sta srcp
    lda p3+1
    sbc #0
    sta srcp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr kex_hash_bytes
    jsr sha256_final
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda p3
    sta dstp
    lda p3+1
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
@done:
    rts

; ---------------------------------------------------------------------------
; Key derivation ranges.  The test harness derives and checks A..F into its
; 384-byte keys array.  The production client needs only C (transmit) and D
; (receive), so its compact 128-byte keys array contains just those two.
; hash4 is dead after H is built and holds the inclusive ending letter here.
; ---------------------------------------------------------------------------
ssh_kex_derive_keys:
    lda #'A'
    ldx #'F'
    bne derive_key_range

ssh_kex_derive_transport_keys:
    lda #'C'
    ldx #'D'

    ; fall through
derive_key_range:
    sta kdf_letter
    stx hash4
    lda #<keys
    sta kdf_dst
    lda #>keys
    sta kdf_dst+1
    lda #64
    sta kdf_len
    lda #0
    sta kdf_len+1
@next:
    lda kdf_letter
    jsr ssh_kdf
    lda kdf_letter
    cmp hash4
    beq @done
    inc kdf_letter
    lda kdf_dst
    clc
    adc #64
    sta kdf_dst
    lda kdf_dst+1
    adc #0
    sta kdf_dst+1
    bne @next
@done:
    rts
