; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_transport.s - SSH-2 binary packet protocol (RFC 4253 section 6)
;
; Receive: bytes stream in from the UCI socket in 512-byte READ_SOCKET
; chunks into resp_buf+2; leftover bytes stay in resp_buf between calls
; (net_pos/net_len), so transport packets may span reads and several
; packets may arrive in one read.  The 4-byte packet length is decrypted
; and bounded before the rest is accepted (never read past rx_pkt).
;
; Send: payload is framed (big-endian length, padding_length >= 4, packet
; length a multiple of 8), encrypted with chacha20-poly1305@openssh.com and
; written in <=128-byte WRITE_SOCKET chunks by net_write.
;
; Sequence numbers are 32-bit little-endian (c_seqp points at them).
; Caller resets them to 0 after NEWKEYS when strict KEX was negotiated.
;
; Public interface:
;   transport_send   payload at (ts_ptr), length ts_len; C=0 ok, C=1 error
;   transport_recv   A = RX_OK / RX_NODATA / RX_EOF / RX_ERR / RX_BADAUTH
;                    / RX_BADPKT ; on RX_OK: rx_msg = first payload byte,
;                    rx_payoff/rx_paylen point at the full payload.
; ===========================================================================

.include "ssh_defs.inc"

.import mem_copy
.import net_poll, net_write, net_pos, net_len, resp_buf, net_wptr, net_wlen
.import rx_pkt, tx_pkt, tx_seq, rx_seq, tx_enc, rx_enc
.import rx_have, rx_need, rx_msg, rx_payoff, rx_paylen, rx_total, tr_err
.import auth_done
.import keys
.import cipher_encrypt_packet, cipher_decrypt_len, cipher_decrypt_packet
.import c_srcp, c_len16, c_keybase, c_seqp, cipher_len_be
.importzp srcp, dstp, len16
.importzp cz_a, cz_b, cz_c, cz_d, cz_e, cz_f, cz_p0, cz_p1

.export transport_recv, transport_send, transport_reset, ts_ptr, ts_len
.export RX_OK, RX_NODATA, RX_EOF, RX_ERR, RX_BADAUTH, RX_BADPKT

RX_OK      = 0
RX_NODATA  = 1
RX_EOF     = 2
RX_ERR     = 3
RX_BADAUTH = 4
RX_BADPKT  = 5

; ssh_net return codes (same values as ssh_net.s; duplicated here because
; ca65 cannot use an imported absolute equate as an immediate)
NET_OK     = 0
NET_NODATA = 1
NET_EOF    = 2
NET_ERR    = 3

TX_MAX_PAYLOAD = 340      ; fits tx_pkt (384 B) with header, pad and tag
RX_MAX_PLEN    = 1452     ; 4 len + 1452 + 16 tag = 1472 = rx_pkt (fits a
                          ; stock OpenSSH 10.x server KEXINIT, ~1.0-1.3 KB)
RX_MAX_PLEN_BIG = 3040    ; post-auth limit: rx_pkt (1472) grows physically
                          ; into the dead BSS_UNION (1602) -> 3074 bytes max,
                          ; 4 + 3040 + 16 = 3060 <= 3074.  Needed for the
                          ; hostkeys-00@openssh.com GLOBAL_REQUEST OpenSSH 10.6
                          ; sends right after USERAUTH_SUCCESS (~2 KB).

.segment "BSS_APP"
ts_ptr:  .res 2
ts_len:  .res 2

.segment "CODE"

; ---------------------------------------------------------------------------
; tr_fill_to: read bytes from the socket into rx_pkt until rx_have reaches
; the 16-bit target in cz_d:cz_c (high:low).
;   out: A = RX_OK / RX_NODATA / RX_EOF / RX_ERR
; ---------------------------------------------------------------------------
tr_fill_to:
@loop:
    lda rx_have+1
    cmp cz_d
    bcc @need
    bne @done
    lda rx_have
    cmp cz_c
    bcs @done
@need:
    ; any bytes left in the current UCI read buffer?
    lda net_pos+1
    cmp net_len+1
    bcc @copy
    bne @poll
    lda net_pos
    cmp net_len
    bcc @copy
@poll:
    jsr net_poll
    cmp #NET_OK
    bne @pollret
    jmp @loop
@pollret:
    cmp #NET_NODATA
    beq @r_nodata
    cmp #NET_EOF
    beq @r_eof
    lda #RX_ERR
    rts
@r_nodata:
    lda #RX_NODATA
    rts
@r_eof:
    lda #RX_EOF
    rts
@done:
    lda #RX_OK
    rts

@copy:
    ; avail = net_len - net_pos  (cz_b:cz_a)
    lda net_len
    sec
    sbc net_pos
    sta cz_a
    lda net_len+1
    sbc net_pos+1
    sta cz_b
    ; want = target - rx_have   (cz_f:cz_e)
    lda cz_c
    sec
    sbc rx_have
    sta cz_e
    lda cz_d
    sbc rx_have+1
    sta cz_f
    ; n = min(avail, want)
    lda cz_b
    cmp cz_f
    bcc @use_avail
    bne @have_n
    lda cz_a
    cmp cz_e
    bcc @use_avail
    jmp @have_n
@use_avail:
    lda cz_a
    sta cz_e
    lda cz_b
    sta cz_f
@have_n:
    ; source = resp_buf + 2 + net_pos
    lda #<(resp_buf+2)
    clc
    adc net_pos
    sta cz_p0
    lda #>(resp_buf+2)
    adc net_pos+1
    sta cz_p0+1
    ; dest = rx_pkt + rx_have
    lda #<rx_pkt
    clc
    adc rx_have
    sta cz_p1
    lda #>rx_pkt
    adc rx_have+1
    sta cz_p1+1
    ; copy cz_f full pages, then cz_e bytes
    ldy #0
    ldx cz_f
    beq @tail
@page:
    lda (cz_p0),y
    sta (cz_p1),y
    iny
    bne @page
    inc cz_p0+1
    inc cz_p1+1
    dex
    bne @page
@tail:
    ldy #0
    ldx cz_e
    beq @advance
@bd:
    lda (cz_p0),y
    sta (cz_p1),y
    iny
    dex
    bne @bd
@advance:
    ; rx_have += n ; net_pos += n
    clc
    lda rx_have
    adc cz_e
    sta rx_have
    lda rx_have+1
    adc cz_f
    sta rx_have+1
    clc
    lda net_pos
    adc cz_e
    sta net_pos
    lda net_pos+1
    adc cz_f
    sta net_pos+1
    jmp @loop

; ---------------------------------------------------------------------------
; transport_recv
; ---------------------------------------------------------------------------
transport_recv:
    lda rx_need
    ora rx_need+1
    beq @need_len
    jmp @fill_rest
@need_len:

    ; ---- need the 4-byte packet length first ----
    lda #4
    sta cz_c
    lda #0
    sta cz_d
    jsr tr_fill_to
    cmp #RX_OK
    beq @got_len
    rts
@got_len:
    lda rx_enc
    beq @plain_len
    ; decrypt the length with the header key (second half of KDF D)
    lda #<rx_pkt
    sta c_srcp
    lda #>rx_pkt
    sta c_srcp+1
    lda #<(keys+64)            ; compact client layout: KDF D at +64
    sta c_keybase
    lda #>(keys+64)
    sta c_keybase+1
    lda #<rx_seq
    sta c_seqp
    lda #>rx_seq
    sta c_seqp+1
    jsr cipher_decrypt_len
    lda cipher_len_be
    ora cipher_len_be+1
    beq @enc_ok
    jmp @bad
@enc_ok:
    lda cipher_len_be+2
    sta cz_b
    lda cipher_len_be+3
    sta cz_a
    jmp @check_len
@plain_len:
    lda rx_pkt
    ora rx_pkt+1
    beq @plain_ok
    jmp @bad
@plain_ok:
    lda rx_pkt+2
    sta cz_b
    lda rx_pkt+3
    sta cz_a
@check_len:
    ; minimum packet_length is 5 (padlen + 4 pad + 1 payload byte)
    lda cz_b
    bne @not_tiny
    lda cz_a
    cmp #5
    bcs @not_tiny
    jmp @bad
@not_tiny:
    ; maximum packet_length is RX_MAX_PLEN (1452) before authentication and
    ; RX_MAX_PLEN_BIG (3040) afterwards (rx_pkt may then use BSS_UNION)
    ldy auth_done
    beq @lim_small
    lda cz_b
    cmp #>RX_MAX_PLEN_BIG
    bcc @len_ok
    bne @len_bad
    lda cz_a
    cmp #<RX_MAX_PLEN_BIG
    bcc @len_ok
    bne @len_bad
    jmp @len_ok
@lim_small:
    lda cz_b
    cmp #>RX_MAX_PLEN
    bcc @len_ok
    bne @len_bad
    lda cz_a
    cmp #<RX_MAX_PLEN
    bcc @len_ok
    bne @len_bad
    jmp @len_ok
@len_bad:
    jmp @bad
@len_ok:
    ; rx_need = rx_total = 4 + len + (rx_enc ? 16 : 0)
    lda cz_a
    clc
    adc #4
    sta rx_total
    lda cz_b
    adc #0
    sta rx_total+1
    lda rx_enc
    beq @store_need
    lda rx_total
    clc
    adc #16
    sta rx_total
    lda rx_total+1
    adc #0
    sta rx_total+1
@store_need:
    lda rx_total
    sta rx_need
    lda rx_total+1
    sta rx_need+1
    lda #4
    sta rx_have
    lda #0
    sta rx_have+1

@fill_rest:
    lda rx_need
    sta cz_c
    lda rx_need+1
    sta cz_d
    jsr tr_fill_to
    cmp #RX_OK
    beq @full
    rts
@full:
    ; if encrypted: verify tag and decrypt body (length stays encrypted)
    lda rx_enc
    beq @plain_done
    lda #<rx_pkt
    sta c_srcp
    lda #>rx_pkt
    sta c_srcp+1
    lda rx_need
    sta c_len16
    lda rx_need+1
    sta c_len16+1
    lda #<(keys+64)
    sta c_keybase
    lda #>(keys+64)
    sta c_keybase+1
    lda #<rx_seq
    sta c_seqp
    lda #>rx_seq
    sta c_seqp+1
    jsr cipher_decrypt_packet
    bcc @plain_done
    lda #0
    sta rx_need
    sta rx_need+1
    sta rx_have
    sta rx_have+1
    lda #RX_BADAUTH
    rts
@plain_done:
    ; packet_length = rx_need - 4 - (rx_enc ? 16 : 0)
    lda rx_need
    sec
    sbc #4
    sta rx_total
    lda rx_need+1
    sbc #0
    sta rx_total+1
    lda rx_enc
    beq @pl_ok
    lda rx_total
    sec
    sbc #16
    sta rx_total
    lda rx_total+1
    sbc #0
    sta rx_total+1
@pl_ok:
    ; padding_length must be >= 4
    lda rx_pkt+4
    cmp #4
    bcc @bad
    sta cz_a
    ; payload_len = packet_length - 1 - padding_length
    lda rx_total
    sec
    sbc cz_a
    sta rx_paylen
    lda rx_total+1
    sbc #0
    sta rx_paylen+1
    bcc @bad
    lda rx_paylen
    sec
    sbc #1
    sta rx_paylen
    lda rx_paylen+1
    sbc #0
    sta rx_paylen+1
    bcc @bad
    lda rx_paylen
    ora rx_paylen+1
    beq @bad
    ; payload starts at rx_pkt + 5
    lda rx_pkt+5
    sta rx_msg
    lda #<(rx_pkt+5)
    sta rx_payoff
    lda #>(rx_pkt+5)
    sta rx_payoff+1
    ; clear receive state
    lda #0
    sta rx_need
    sta rx_need+1
    sta rx_have
    sta rx_have+1
    ; rx_seq++
    inc rx_seq
    bne @seq_ok
    inc rx_seq+1
    bne @seq_ok
    inc rx_seq+2
    bne @seq_ok
    inc rx_seq+3
@seq_ok:
    lda #RX_OK
    rts
@bad:
    lda #0
    sta rx_need
    sta rx_need+1
    sta rx_have
    sta rx_have+1
    lda #RX_BADPKT
    rts

; ---------------------------------------------------------------------------
; transport_reset: per-connection transport state, call before net_open.
;   Sequence numbers start at 0 for every TCP connection and encryption is
;   off until this connection's NEWKEYS.  Without this a second connection
;   in the same PRG run (after an accepted host key and a failed auth) would
;   still have tx_enc/rx_enc = 1 and encrypt its plaintext KEXINIT with the
;   previous connection's keys - the server sees garbage and hangs up.
; ---------------------------------------------------------------------------
transport_reset:
    lda #0
    sta auth_done             ; back to the 1452-byte receive window
    sta tx_enc
    sta rx_enc
    sta rx_need
    sta rx_need+1
    sta rx_have
    sta rx_have+1
    sta rx_total
    sta rx_total+1
    sta tr_err
    sta tx_seq
    sta tx_seq+1
    sta tx_seq+2
    sta tx_seq+3
    sta rx_seq
    sta rx_seq+1
    sta rx_seq+2
    sta rx_seq+3
    rts

; ---------------------------------------------------------------------------
; transport_send: payload at (ts_ptr)/ts_len
;   out: C=0 ok (sequence number incremented), C=1 error
; ---------------------------------------------------------------------------
transport_send:
    lda ts_len+1
    beq @len_ok
    cmp #>TX_MAX_PAYLOAD
    bne @big
    lda ts_len
    cmp #<TX_MAX_PAYLOAD
    bcc @len_ok
@big:
    jmp @toobig
@len_ok:

    ; Padding so that the encrypted unit is a multiple of 8 bytes:
    ;   cleartext (aadlen = 0): (4 + packet_length) % 8 == 0
    ;   chacha20-poly1305@openssh.com (aadlen = 4, the length field is the
    ;   AAD): packet_length % 8 == 0, which is what OpenSSH enforces
    ;   ("padding error" otherwise). packet_length = 1 + len + padlen.
    lda ts_len
    clc
    adc #5                    ; 4-byte length field + padlen byte + payload
    sta cz_c
    lda tx_enc
    beq @pad_mod
    lda cz_c
    sec
    sbc #4                    ; exclude the AAD length field
    sta cz_c
@pad_mod:
    lda cz_c
    and #7
    sta cz_c
    lda #8
    sec
    sbc cz_c
    and #7
    cmp #4
    bcs @pad_ok
    clc
    adc #8
@pad_ok:
    sta cz_d                  ; padding_length

    ; packet_length = 1 + len + padlen   (cz_f:cz_e, big-endian on wire)
    lda ts_len
    clc
    adc cz_d
    sta cz_e
    lda ts_len+1
    adc #0
    sta cz_f
    inc cz_e
    bne @pl_ok
    inc cz_f
@pl_ok:
    lda #0
    sta tx_pkt
    sta tx_pkt+1
    lda cz_f
    sta tx_pkt+2
    lda cz_e
    sta tx_pkt+3
    lda cz_d
    sta tx_pkt+4

    ; copy payload to tx_pkt+5
    lda ts_ptr
    sta srcp
    lda ts_ptr+1
    sta srcp+1
    lda #<(tx_pkt+5)
    sta dstp
    lda #>(tx_pkt+5)
    sta dstp+1
    lda ts_len
    sta len16
    lda ts_len+1
    sta len16+1
    jsr mem_copy

    ; zero padding (dstp now points just past the payload)
    lda #0
    ldx cz_d
    beq @pad_done
@padz:
    ldy #0
    sta (dstp),y
    inc dstp
    bne @pad_nc
    inc dstp+1
@pad_nc:
    dex
    bne @padz
@pad_done:

    lda tx_enc
    beq @plain_send
    ; cipher input: 4-byte length + packet body (c_len16 = 4 + packet_length)
    lda cz_e
    clc
    adc #4
    sta c_len16
    lda cz_f
    adc #0
    sta c_len16+1
    lda #<tx_pkt
    sta c_srcp
    lda #>tx_pkt
    sta c_srcp+1
    lda #<keys                ; compact client layout: KDF C at +0
    sta c_keybase
    lda #>keys
    sta c_keybase+1
    lda #<tx_seq
    sta c_seqp
    lda #>tx_seq
    sta c_seqp+1
    jsr cipher_encrypt_packet
    ; wire length = c_len16 + 16-byte tag
    lda c_len16
    clc
    adc #16
    sta net_wlen
    lda c_len16+1
    adc #0
    sta net_wlen+1
    jmp @do_write
@plain_send:
    lda cz_e
    clc
    adc #4
    sta net_wlen
    lda cz_f
    adc #0
    sta net_wlen+1
@do_write:
    lda #<tx_pkt
    sta net_wptr
    lda #>tx_pkt
    sta net_wptr+1
    jsr net_write
    bcs @fail
    ; tx_seq++
    inc tx_seq
    bne @seq_ok
    inc tx_seq+1
    bne @seq_ok
    inc tx_seq+2
    bne @seq_ok
    inc tx_seq+3
@seq_ok:
    clc
    rts
@fail:
    lda #1
    sta tr_err
    sec
    rts
@toobig:
    lda #2
    sta tr_err
    sec
    rts
