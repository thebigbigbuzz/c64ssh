; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; chacha_zp.s - zero-page allocation for c64-ChaCha20-Poly1305 (consumer)
;
; The library's default zp_config.s collides with c64-x25519 / c64-nist-curves
; / sha2 and with the application.  This file replaces it: every slot below is
; an absolute zero-page equate exported with .exportzp, chosen from the free
; ranges left by the other libraries:
;
;   $02-$03  nist-curves tmp1/tmp2
;   $04-$13  ChaCha tmp/word32/data pointer/counters (10+6 = 16 bytes)
;   $14-$2F  x25519 ($14-$2F; nist reuses $22-$2D when x25519 is idle)
;   $17-$1A  ChaCha poly scratch (sits inside the x25519 range: the two are
;            never live at the same time; see CIPHER-ZP-NOTES below)
;   $30-$33  ChaCha poly pointers
;   $34-$3A  client ZP (see client_zp.s)
;   $3B-$3C  nist-curves ec_scalar_ptr
;   $3D-$3F  client ZP
;   $40-$7F  x25519 fe_wide
;   $80-$83  sha2 pointer/length
;   $84-$BA  ssh_zp application variables
;   $BB-$FA  ChaCha working state (64 bytes)
;   $FB-$FE  nist-curves pointers
;   $FF      client ZP
;
; CIPHER-ZP-NOTES: x25519's zp_config roster covers $14-$2F, so $17-$1A
; ($poly_carry/$poly_tmp/$ct_diff_raw/$ct_sign_mask) overlap x25519 slots
; $18-$1B.  X25519 and ChaCha/Poly1305 never run concurrently: the handshake
; runs X25519 first, and the cipher is only used for packet I/O when no
; session key exchange is in progress.  None of the six need state across
; calls (they are all per-operation scratch), so the overlap is safe.
; ===========================================================================

; --- ChaCha20 / Poly1305 ---
chacha20poly1305_zp_tmp1 = $04
chacha20poly1305_zp_tmp2 = $05
w32_src1                 = $06      ; 2 bytes ($06-$07)
w32_src2                 = $08      ; 2 bytes ($08-$09)
w32_dst                  = $0A      ; 2 bytes ($0A-$0B)
cc20_round               = $0C
cc20_qr_idx              = $0D
cc20_data_ptr            = $0E      ; 2 bytes ($0E-$0F)
cc20_remain              = $10
cc20_buf_pos             = $11
poly_i                   = $12
poly_j                   = $13
poly_carry               = $17
poly_tmp                 = $18
ct_diff_raw              = $19
ct_sign_mask             = $1A
chacha20poly1305_zp_ptr1 = $30      ; 2 bytes ($30-$31)
chacha20poly1305_zp_ptr2 = $32      ; 2 bytes ($32-$33)
cc20_work                = $BB      ; 64 bytes ($BB-$FA)
cc20_keystream           = $BB

.exportzp chacha20poly1305_zp_tmp1, chacha20poly1305_zp_tmp2
.exportzp w32_src1, w32_src2, w32_dst
.exportzp cc20_round, cc20_qr_idx, cc20_data_ptr, cc20_remain, cc20_buf_pos
.exportzp poly_i, poly_j, poly_carry, poly_tmp
.exportzp ct_diff_raw, ct_sign_mask
.exportzp chacha20poly1305_zp_ptr1, chacha20poly1305_zp_ptr2
.exportzp cc20_work, cc20_keystream
