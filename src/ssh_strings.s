; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_strings.s - NUL-terminated algorithm names and SSH identifiers
; ===========================================================================

.segment "RODATA"

.export str_ver_client
.export str_kex_curve25519, str_kex_curve25519_libssh
.export str_hostkey_ecdsa, str_nistp256, str_ecdsa_sha2
.export str_cipher_chacha, str_mac_hmac256, str_none
.export str_strict_kex_c, str_strict_kex_s, str_ext_info_c
.export str_publickey, str_password, str_ssh_connection
.export str_kex_algs, str_hostkey_algs, str_ciphers, str_macs, str_comp
.export str_n256, str_p256, str_n256_half

str_ver_client:          .byte "SSH-2.0-C64U_SSH_0.4.12", 0

str_kex_curve25519:      .byte "curve25519-sha256", 0
str_kex_curve25519_libssh: .byte "curve25519-sha256@libssh.org", 0
str_hostkey_ecdsa:       .byte "ecdsa-sha2-nistp256", 0
; "nistp256" is the tail of the host-key name (and NUL-terminated there);
; aliasing the duplicates saves 29 bytes of RODATA.
str_nistp256 = str_hostkey_ecdsa + 11
str_ecdsa_sha2 = str_hostkey_ecdsa
str_cipher_chacha:       .byte "chacha20-poly1305@openssh.com", 0
str_mac_hmac256:         .byte "hmac-sha2-256", 0
str_none:                .byte "none", 0
str_strict_kex_c:        .byte "kex-strict-c-v00@openssh.com", 0
str_strict_kex_s:        .byte "kex-strict-s-v00@openssh.com", 0
str_ext_info_c:          .byte "ext-info-c", 0
str_publickey:           .byte "publickey", 0
str_password:            .byte "password", 0
str_ssh_connection:      .byte "ssh-connection", 0

str_kex_algs:   .byte "curve25519-sha256,curve25519-sha256@libssh.org,ext-info-c,kex-strict-c-v00@openssh.com", 0
str_hostkey_algs: .byte "ecdsa-sha2-nistp256", 0
str_ciphers:    .byte "chacha20-poly1305@openssh.com", 0
str_macs:       .byte "hmac-sha2-256", 0
str_comp:       .byte "none", 0

; P-256 group order n and field prime p, big-endian
str_n256:       .byte $FF,$FF,$FF,$FF,$00,$00,$00,$00,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF
                .byte $BC,$E6,$FA,$AD,$A7,$17,$9E,$84,$F3,$B9,$CA,$C2,$FC,$63,$25,$51
str_p256:       .byte $FF,$FF,$FF,$FF,$00,$00,$00,$01,$00,$00,$00,$00,$00,$00,$00,$00
                .byte $00,$00,$00,$00,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF,$FF
; n/2 (floor), big-endian - low-S normalization target
str_n256_half:  .byte $7F,$FF,$FF,$FF,$80,$00,$00,$00,$7F,$FF,$FF,$FF,$FF,$FF,$FF,$FF
                .byte $DE,$73,$7D,$56,$D3,$8B,$CF,$42,$79,$DC,$E5,$61,$7E,$31,$92,$A8
