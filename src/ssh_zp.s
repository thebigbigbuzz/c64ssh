; ===========================================================================
; ssh_zp.s - application zero-page allocation
;
; Placed at $84-$F9 by src/ssh_client.cfg.  The linked libraries own their
; default slots elsewhere in zero page:
;   nist-curves : $02-$03, $22-$2F, $3B-$3C, $FB-$FF
;   x25519      : $14-$16, $1C, $1E-$2F, $40-$7F
;   sha2        : $80-$83
; ===========================================================================

.segment "ZEROPAGE"

.exportzp wp, rp, rend, srcp, dstp, len16, val32, strp, strl
.exportzp p1, p2, p3, mp_dst, mp_be_p, nl_p, nl_l
.exportzp hm_keyp, hm_keylen, hm_msgp, hm_msglen
.exportzp i8, j8, tmp8, tmp16, inptr, inlen, tx_len
.exportzp ssh_status, ssh_stage

wp:         .res 2      ; write cursor for wire helpers
rp:         .res 2      ; read cursor
rend:       .res 2      ; read end
srcp:       .res 2      ; source pointer
dstp:       .res 2      ; destination pointer (mem_copy)
len16:      .res 2      ; byte count / string length
val32:      .res 4      ; big-endian uint32 scratch
strp:       .res 2      ; string slice pointer
strl:       .res 2      ; string slice length
p1:         .res 2
p2:         .res 2
p3:         .res 2
mp_dst:     .res 2      ; destination for r_mpint32
mp_be_p:    .res 2      ; source pointer for mpint encoding
nl_p:       .res 2      ; saved name-list slice pointer
nl_l:       .res 2      ; saved name-list slice length
hm_keyp:    .res 2      ; HMAC key pointer
hm_keylen:  .res 2      ; HMAC key length
hm_msgp:    .res 2      ; HMAC message pointer
hm_msglen:  .res 2      ; HMAC message length
i8:         .res 1
j8:         .res 1
tmp8:       .res 1
tmp16:      .res 2
inptr:      .res 2      ; input SSH payload pointer
inlen:      .res 2      ; input SSH payload length
tx_len:     .res 2      ; output SSH payload length (tx_buf)
ssh_status: .res 1      ; status / error code
ssh_stage:  .res 1      ; protocol stage flag
