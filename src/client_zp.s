; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; client_zp.s - client-owned zero-page variables
;
; Free slots left by x25519 ($14-$2F, $40-$7F), nist-curves ($02-$03,
; $22-$2D, $3B-$3C, $FB-$FE), sha2 ($80-$83), the ChaCha map
; ($04-$13, $17-$1A, $30-$33, $BB-$FA) and ssh_zp ($84-$BA):
;   $15 $16 $1B $1C $1D $34-$3A $3D-$3F $FF   (16 bytes)
; ===========================================================================

cz_a      = $15
cz_b      = $16
cz_c      = $1B
cz_d      = $1C
cz_e      = $1D
cz_p0     = $34      ; 2 bytes ($34-$35)
cz_p1     = $36      ; 2 bytes ($36-$37)
cz_p2     = $38      ; 2 bytes ($38-$39)
cz_f      = $3A
cz_g      = $3D
cz_h      = $3E
cz_i      = $3F
cz_q      = $3D      ; 2-byte pointer alias ($3D-$3E) for render
cz_cur    = $FF      ; current character / scratch

.exportzp cz_a, cz_b, cz_c, cz_d, cz_e
.exportzp cz_p0, cz_p1, cz_p2
.exportzp cz_f, cz_g, cz_h, cz_i, cz_q, cz_cur
