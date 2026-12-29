; ===========================================================================
; ssh_data.s - application working buffers (segment APP)
;
; Placed in MAIN (file-backed, writable).  Everything the KEX and public-key
; auth modules keep between calls lives here.  The test harness also injects
; vectors into this region via the ld65 map labels.
; ===========================================================================

.segment "APP"

.export mp_be
.export tx_buf
.export ic_buf, ic_len, is_buf, is_len
.export vs_buf, vs_len, ks_buf, ks_len, sig_buf, sig_len
.export qc_buf, qs_buf, k_secret, h_buf, session_id, kex_cookie
.export keys
.export verify_struct
.export kex_flags, kex_err
.export x25_priv_copy
.export auth_user, auth_user_len, auth_priv, auth_hash, pubkey_blob, pubkey_blob_len
.export sig_r, sig_s, sig_blob, sig_blob_len
.export kdf_dst, kdf_len
.export rfc_v, rfc_k, rfc_t, rfc_x, rfc_h1, rfc_kout
.export sign_buf, sign_len
.export test_status
.export xout_buf, hash4, k_mpint, k_mpint_len, kdf_letter
.export pub_x, pub_y, x_be, r_le, d_le, rd_le, h_le, sum_le, k_le, kinv_le, s_le
.export hm_kblk, hm_msg, hm_inner, hm_out, sig_inner, sig_hash, req_len

; --- wire scratch ------------------------------------------------------------
mp_be:        .res 32          ; big-endian form of a little-endian 32-byte value
hash4:        .res 4           ; big-endian uint32 used by hash_str
k_mpint:      .res 40          ; SSH mpint encoding of K (shared secret)
k_mpint_len:  .res 2
kdf_letter:   .res 1

; --- outbound SSH payload ----------------------------------------------------
tx_buf:       .res 512         ; current outgoing payload (KEX / auth)

; --- KEX transcript ----------------------------------------------------------
kex_cookie:   .res 16          ; client KEXINIT cookie (from DRBG)
ic_buf:       .res 320         ; I_C: client KEXINIT payload
ic_len:       .res 2
is_buf:       .res 1024        ; I_S: server KEXINIT payload
is_len:       .res 2
vs_buf:       .res 256         ; V_S: server identification string (no CRLF)
vs_len:       .res 2
ks_buf:       .res 256         ; K_S: server host key blob
ks_len:       .res 2
sig_buf:      .res 192         ; server signature blob
sig_len:      .res 2
qc_buf:       .res 32          ; Q_C: client ephemeral public key
qs_buf:       .res 32          ; Q_S: server ephemeral public key
k_secret:     .res 32          ; X25519 shared secret (little-endian)
h_buf:        .res 32          ; exchange hash H (SHA-256)
session_id:   .res 32          ; first H; fixed for the connection
keys:         .res 384         ; A..F derived keys, 64 bytes each
.align 32
verify_struct: .res 160        ; r|s|SHA256(H)|Qx|Qy for ecdsa_verify_256
kex_flags:    .res 1           ; bit0 strict kex negotiated
kex_err:      .res 1
x25_priv_copy: .res 32         ; unclamped copy of the client ephemeral scalar

; --- KDF ---------------------------------------------------------------------
kdf_dst:      .res 2
kdf_len:      .res 2

; --- public-key auth ---------------------------------------------------------
auth_user:    .res 64          ; NUL-terminated login name
auth_user_len: .res 2
auth_priv:    .res 32          ; user private key d (big-endian)
auth_hash:    .res 32          ; SHA-256(session_id || request-so-far)
pubkey_blob:  .res 128         ; SSH public key blob
pubkey_blob_len: .res 2
.align 32
sig_r:        .res 32          ; signature r (big-endian)
sig_s:        .res 32          ; signature s (big-endian)
sig_blob:     .res 160         ; encoded signature blob
sig_blob_len: .res 2

; --- RFC 6979 HMAC-DRBG scratch ---------------------------------------------
rfc_v:        .res 32
rfc_k:        .res 32
rfc_t:        .res 32
rfc_x:        .res 32          ; int2octets(d)
rfc_h1:       .res 32          ; bits2octets(h)
rfc_kout:     .res 32          ; candidate nonce k (big-endian)

; --- signature preimage ------------------------------------------------------
sign_buf:     .res 512
sign_len:     .res 2

; --- ECDSA signing scratch ----------------------------------------------------
.align 32
pub_x:        .res 32          ; user public key Qx (big-endian)
pub_y:        .res 32          ; user public key Qy (big-endian)
x_be:         .res 32          ; affine x (big-endian)
.align 32
r_le:         .res 32
d_le:         .res 32
rd_le:        .res 32
h_le:         .res 32
sum_le:       .res 32
k_le:         .res 32
kinv_le:      .res 32
s_le:         .res 32
.align 32
sig_hash:     .res 32          ; SHA-256(session_id || request-prefix)
.align 32
hm_kblk:      .res 64          ; HMAC padded key block
hm_msg:       .res 128         ; HMAC message staging
hm_inner:     .res 32          ; inner digest
hm_out:       .res 32          ; HMAC output
sig_inner:    .res 96          ; mpint(r) || mpint(s)
req_len:      .res 2           ; publickey request prefix length

; --- test output -------------------------------------------------------------
test_status:  .res 16
xout_buf:     .res 64
