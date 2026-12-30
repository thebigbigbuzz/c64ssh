; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_defs.inc - SSH-2 protocol constants for the C64SSH client
;
; Shared by ssh_wire.s, ssh_kex.s, ssh_pubkey.s and the crypto test harness.
; ===========================================================================

; --- transport / auth message numbers (RFC 4253, 4252) ----------------------
SSH_MSG_DISCONNECT          = 1
SSH_MSG_IGNORE              = 2
SSH_MSG_UNIMPLEMENTED       = 3
SSH_MSG_DEBUG               = 4
SSH_MSG_SERVICE_REQUEST     = 5
SSH_MSG_SERVICE_ACCEPT      = 6
SSH_MSG_EXT_INFO            = 7
SSH_MSG_KEXINIT             = 20
SSH_MSG_NEWKEYS             = 21
SSH_MSG_KEX_ECDH_INIT       = 30
SSH_MSG_KEX_ECDH_REPLY      = 31
SSH_MSG_USERAUTH_REQUEST    = 50
SSH_MSG_USERAUTH_FAILURE    = 51
SSH_MSG_USERAUTH_SUCCESS    = 52
SSH_MSG_USERAUTH_BANNER     = 53
SSH_MSG_USERAUTH_PK_OK      = 60

; --- fixed sizes -------------------------------------------------------------
SSH_KEY32           = 32
SSH_SHA256_LEN      = 32
SSH_COOKIE_LEN      = 16
SSH_HOSTKEY_MAX     = 128
SSH_SIG_MAX         = 128
SSH_USER_MAX        = 64

; --- kex status codes (ssh_status) -------------------------------------------
KEX_OK              = 0
KEX_ERR_WIRE        = 1
KEX_ERR_ALG         = 2
KEX_ERR_SHARED      = 3
KEX_ERR_HOSTKEY     = 4
KEX_ERR_HOSTSIG     = 5
KEX_ERR_STATE       = 6
KEX_ERR_MPINT       = 7

; --- public-key auth status codes --------------------------------------------
AUTH_OK             = 0
AUTH_ERR_KEY        = 1
AUTH_ERR_WIRE       = 2
AUTH_ERR_SIGN       = 3

; --- ECDSA P-256 group order n (big-endian, 32 bytes) ------------------------
; n = FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551
; n/2 (floor) = 7FFFFFFF 80000000 7FFFFFFF 7FFFFFFF 5E737D56 D38BCF42 79DCE561 7E3192A8
