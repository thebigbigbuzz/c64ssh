; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; client_data.s - crypto working buffers for the C64SSH client
;
; Same public symbols as ssh_data.s, but compacted for the 64 KB C64:
;   * a small persistent block (session_id, transport keys C/D, public key,
;     tx_buf),
;   * a transient union shared by the KEX phase and the authentication phase.
;
; The server KEXINIT (I_S) has no buffer: ssh_kex_parse_kexinit absorbs it
; straight from rx_pkt into the running SHA-256 of the exchange hash H, so
; there is no KEXINIT size limit (rx_pkt is sized for a stock OpenSSH 10.x
; KEXINIT) and the union lost its old 1024-byte is_buf.
;
; KEX union (in the BSS area at $E000, offsets from union_base):
;   ic_buf        0     384   client KEXINIT payload (I_C; 268 bytes today,
;                             must not overrun into vs_buf)
;                             (verify_struct aliases ic_buf: I_C is dead once
;                              H has been computed, before verification)
;   vs_buf        384   128   server version string (V_S)
;   ks_buf        512   128   server host key blob (K_S)
;   sig_buf       640   128   server signature blob
;                             (x25_priv_copy at +0 and kex_cookie at +32 are
;                              dead before sig_buf is written)
;   qc_buf        768   32    client ephemeral public key (Q_C)
;   qs_buf        800   32    server ephemeral public key (Q_S)
;   k_secret      832   32    X25519 shared secret
;   k_mpint       864   40    SSH mpint K
;   h_buf         904   32    exchange hash H (mp_be aliases h_buf: mp_be is
;                             only used before H is computed)
;   ic_len        936   2
;   vs_len        938   2
;   ks_len        940   2
;   sig_len       942   2
;   k_mpint_len   944   2
;   kdf_letter    946   1
;   kdf_dst       947   2
;   kdf_len       949   2
;   hash4         951   4
;   (the KEX block is 955 bytes and is padded to the 1602 bytes the
;    auth-phase aliases below span)
;
; Auth union aliases (all inside the union area; the KEX fields are dead
; once NEWKEYS/KDF have run):
;   hostkey_hash  0     32    SHA-256(K_S) for the TOFU prompt (after KEX)
;   hostkey_b64   32    48    base64 fingerprint
;   (auth aliases overlay the KEX union: max offset 1602 <= union size)
;   sign_buf      0     352   string(session_id) || request prefix
;   sign_len      352   2
;   sig_r         384   32
;   sig_s         416   32
;   sig_blob      448   160
;   sig_blob_len  608   2
;   auth_hash     610   32
;   rfc_v         642   32
;   rfc_k         674   32
;   rfc_t         706   32
;   rfc_x         738   32
;   rfc_h1        770   32
;   rfc_kout      802   32
;   pub_x         864   32
;   pub_y         896   32
;   x_be          928   32
;   r_le          960   32
;   d_le          992   32
;   rd_le         1024  32
;   h_le          1056  32
;   sum_le        1088  32
;   k_le          1120  32
;   kinv_le       1152  32
;   s_le          1184  32
;   sig_hash      1216  32
;   hm_kblk       1248  64
;   hm_msg        1312  128
;   hm_inner      1440  32
;   hm_out        1472  32
;   sig_inner     1504  96
;   req_len       1600  2
; ===========================================================================

; Persistent buffers live in BSS_APP (RAM after the crypto union) instead of
; in BANK: they are zero-initialised at boot either way, and the file-resident
; BANK space they free is needed for the scrollback module - especially in
; the 80-column build, whose BSS tail is 1200 bytes smaller.  tx_buf stays in
; APP (BANK) in the 80-column build because its BSS tail has no room left.
.segment "BSS_APP"

; rx_pkt (client_buffers.s) is the last BSS item and must sit immediately
; before BSS_UNION: after authentication the union is dead and transport_recv
; lets rx_pkt grow into it for large post-auth packets (RX_MAX_PLEN_BIG).
.import rx_pkt
.assert union_base = rx_pkt + 1472, lderror, "rx_pkt must be contiguous with BSS_UNION"

; --- persistent across phases -----------------------------------------------
session_id:      .res 32
; Production needs only KDF C (client->server) and D (server->client).
; The standalone crypto harness uses ssh_data.s and still checks all A..F.
keys:            .res 128
pubkey_blob:     .res 128
pubkey_blob_len: .res 2
; auth_user (64) and auth_priv (32) live in BSS2 (client_buffers.s): they are
; per-boot state, and moving them out of APP freed 96 bytes in the full BANK.
kex_flags:       .res 1
kex_err:         .res 1
.ifdef BUILD40
.segment "BSS_APP"
.else
.segment "APP"            ; 80-column build: BSS tail too small for tx_buf
.endif
tx_buf:          .res 320

; uci_buf aliases tx_buf: every UCI command that reads a response into
; uci_buf runs after the payload has been copied to tx_pkt (or with no
; tx_buf content that matters), so the two never need to be live at once.
uci_buf = tx_buf

; --- transient union (BSS area, zeroed at boot) ------------------------------
.segment "BSS_UNION"
union_base:
ic_buf:          .res 384
vs_buf:          .res 128
ks_buf:          .res 128
sig_buf:         .res 128
qc_buf:          .res 32
qs_buf:          .res 32
k_secret:        .res 32
k_mpint:         .res 40
h_buf:           .res 32
ic_len:          .res 2
vs_len:          .res 2
ks_len:          .res 2
sig_len:         .res 2
k_mpint_len:     .res 2
kdf_letter:      .res 1
kdf_dst:         .res 2
kdf_len:         .res 2
hash4:           .res 4
kex_union_end:
; The auth-phase aliases below reach union_base+1601; the union span must
; cover the larger of the two layouts.
.assert (* - union_base) <= 1602, error, "KEX union grew past the auth aliases"
.res 1602 - (* - union_base)

; --- aliases (KEX overlaps) ---------------------------------------------------
verify_struct  = ic_buf
x25_priv_copy  = sig_buf
kex_cookie     = sig_buf + 32
mp_be          = h_buf

; --- auth-phase aliases inside the union -------------------------------------
hostkey_hash   = union_base + 0
hostkey_b64    = union_base + 32
sign_buf       = union_base + 0
sign_len       = union_base + 352
sig_r          = union_base + 384
sig_s          = union_base + 416
sig_blob       = union_base + 448
sig_blob_len   = union_base + 608
auth_hash      = union_base + 610
rfc_v          = union_base + 642
rfc_k          = union_base + 674
rfc_t          = union_base + 706
rfc_x          = union_base + 738
rfc_h1         = union_base + 770
rfc_kout       = union_base + 802
pub_x          = union_base + 864
pub_y          = union_base + 896
x_be           = union_base + 928
r_le           = union_base + 960
d_le           = union_base + 992
rd_le          = union_base + 1024
h_le           = union_base + 1056
sum_le         = union_base + 1088
k_le           = union_base + 1120
kinv_le        = union_base + 1152
s_le           = union_base + 1184
sig_hash       = union_base + 1216
hm_kblk        = union_base + 1248
hm_msg         = union_base + 1312
hm_inner       = union_base + 1440
hm_out         = union_base + 1472
sig_inner      = union_base + 1504
req_len        = union_base + 1600

.export mp_be, tx_buf, uci_buf
.export ic_buf, ic_len
.export vs_buf, vs_len, ks_buf, ks_len, sig_buf, sig_len
.export qc_buf, qs_buf, k_secret, h_buf, session_id, kex_cookie, keys
.export verify_struct, kex_flags, kex_err, x25_priv_copy
.export auth_hash, pubkey_blob, pubkey_blob_len
.export sig_r, sig_s, sig_blob, sig_blob_len
.export kdf_dst, kdf_len, rfc_v, rfc_k, rfc_t, rfc_x, rfc_h1, rfc_kout
.export sign_buf, sign_len
.export hash4, k_mpint, k_mpint_len, kdf_letter
.export pub_x, pub_y, x_be, r_le, d_le, rd_le, h_le, sum_le, k_le, kinv_le, s_le
.export hm_kblk, hm_msg, hm_inner, hm_out, sig_inner, sig_hash, req_len
.export hostkey_hash, hostkey_b64
