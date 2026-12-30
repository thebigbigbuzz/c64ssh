; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; ssh_net.s - UCI Network target driver, random bytes, console helpers
;
; Register-level Ultimate Command Interface (UCI) primitives adapted from
; src/m0_uci.s (already verified against a mock UCI state machine).  The
; timing/fence pattern (settle after every register write, STATE bit-5 reply
; wait, one DATA_ACC pulse per transaction, CIA1 TOD wall-clock timeouts)
; follows JC-000/c64-https (MIT); see THIRD-PARTY-NOTICES.md.
;
; Network status codes returned by the entry points:
;   NET_OK=0   NET_NODATA=1   NET_EOF=2   NET_ERR=3
;   OPEN_NO_UCI=1 OPEN_TIMEOUT=2 OPEN_STATUS=3 OPEN_NOHANDLE=4
;
; Register contract: all parameters live in the shared client variables
; (client_buffers.s); zero-page pointers cz_p0..cz_p2 (client_zp.s) are used
; for indirect access and are clobbered by these routines.
; ===========================================================================

.include "ssh_config.inc"

; the runtime server address: srv_host (IPv4 text) and srv_port_num (binary),
; both edited in the login form (login.s)
.import srv_host, srv_port_num
.import sha256_init, sha256_update, sha256_final, sha256_digest
.importzp sha2_src, sha2_len
.importzp cz_p0, cz_p1, cz_p2

.import sock_handle, net_pos, net_len, uci_status_buf, uci_status_len
.import uci_resp_count, uci_tmpa, uci_tmpb, uci_tmpc, uci_tmp16, uci_tmp16b
.import uci_tol_last, uci_tol_elapsed, resp_ptr, resp_max, resp_buf, uci_buf
.import net_wptr, net_wlen, net_rtmp, rng_dst, rng_len, rng_ctr, rng_seed, tmp_buf
.import rx_idle_reset                ; CLIENT_HIGH (c64ssh.s)

.export uci_settle, uci_begin, uci_put, uci_wait_idle
.export uci_push_wait, uci_check_err, uci_read_resp, uci_drain_resp
.export uci_drain_status, uci_ack
.export uci_status_is_ok, uci_status_is_closed, uci_status_is_nodata
.export net_open, net_close, net_write, net_poll, net_random, rng_fill
.export NET_OK, NET_NODATA, NET_EOF, NET_ERR
.export OPEN_NO_UCI, OPEN_TIMEOUT, OPEN_STATUS, OPEN_NOHANDLE

NET_OK      = 0
NET_NODATA  = 1
NET_EOF     = 2
NET_ERR     = 3
OPEN_NO_UCI = 1
OPEN_TIMEOUT= 2
OPEN_STATUS = 3
OPEN_NOHANDLE=4

; --- hardware -----------------------------------------------------------------
UCI_STATUS      = $DF1C
UCI_CONTROL     = $DF1C
UCI_CMD_DATA    = $DF1D
UCI_ID          = $DF1D
UCI_RESP_DATA   = $DF1E
UCI_STATUS_DATA = $DF1F
CIA_TOD_TENTHS  = $DC08
CIA_TOD_SEC     = $DC09
CIA_TOD_MIN     = $DC0A
CIA_TOD_HOUR    = $DC0B
SID_OSC3        = $D41B
SID_FREQ3_LO    = $D40E
SID_FREQ3_HI    = $D40F
SID_CTRL3       = $D412
VIC_D011        = $D011
VIC_D012        = $D012

UCI_ID_VALUE      = $C9
UCI_STAT_DATA_AV  = $80
UCI_STAT_STAT_AV  = $40
UCI_STAT_STATE    = $30
UCI_STAT_REPLY_VALID = $20
UCI_STAT_ERROR    = $08
UCI_STAT_ABORT_PENDING = $04
UCI_STAT_CMD_BUSY = $01
UCI_CTRL_PUSH_CMD = $01
UCI_CTRL_DATA_ACC = $02
UCI_CTRL_ABORT    = $04
UCI_CTRL_CLR_ERR  = $08

UCI_TARGET_NETWORK   = $03
UCI_TARGET_CONTROL   = $04
UCI_CMD_TCP_CONNECT  = $07
UCI_CMD_SOCKET_CLOSE = $09
UCI_CMD_SOCKET_READ  = $10
UCI_CMD_SOCKET_WRITE = $11
UCI_CMD_GET_RANDOM   = $20

; Bytes requested per UCI SOCKET_READ and the size of resp_buf's data area
; (resp_buf = 2-byte length prefix + 256 + slack).  The 80-column build needs
; the 256 bytes of BSS more than the read chunk: at 64 MHz turbo one extra UCI
; transaction per 256 bytes is free, while the freed BANK space is what lets
; the scrollback code fit.
UCI_READ_CHUNK       = 256
RESP_BUF_SIZE        = UCI_READ_CHUNK + 8   ; 2-byte count + slack, mirrored in client_buffers.s
UCI_TIMEOUT_TENTHS   = 250    ; 25 s wall clock (OPEN_TCP DNS can be slow)
WRITE_CHUNK          = 128

.segment "CODE"

; ---------------------------------------------------------------------------
; timing / low-level UCI register helpers
; ---------------------------------------------------------------------------

; uci_settle: ~5455 cycle fence after a register write.  Preserves A/X/Y.
uci_settle:
    pha
    txa
    pha
    tya
    pha
    ldx #5
@outer:
    ldy #217
@inner:
    dey
    bne @inner
    dex
    bne @outer
    pla
    tay
    pla
    tax
    pla
    rts

; uci_begin: A = target id (first command byte)
uci_begin:
    sta UCI_CMD_DATA
    jsr uci_settle
    rts

; uci_put: A = command/parameter byte
uci_put:
    sta UCI_CMD_DATA
    jsr uci_settle
    rts

; uci_wait_idle: wait until STATE==0, ABORT_PENDING==0, CMD_BUSY==0.
; Out: C=0 idle, C=1 timeout (25 s).
uci_wait_idle:
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    sta uci_tol_last
    lda #0
    sta uci_tol_elapsed
@loop:
    lda UCI_STATUS
    and #(UCI_STAT_STATE | UCI_STAT_ABORT_PENDING | UCI_STAT_CMD_BUSY)
    beq @idle
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    cmp uci_tol_last
    beq @again
    sta uci_tol_last
    inc uci_tol_elapsed
    lda uci_tol_elapsed
    cmp #UCI_TIMEOUT_TENTHS
    bcc @again
    sec
    rts
@again:
    jmp @loop
@idle:
    clc
    rts

; uci_push_wait: clear ERROR, push command, wait for reply staged ($20) or
; ERROR ($08).  C=0 ready, C=1 timeout.
uci_push_wait:
    lda #UCI_CTRL_CLR_ERR
    sta UCI_CONTROL
    jsr uci_settle
    lda #UCI_CTRL_PUSH_CMD
    sta UCI_CONTROL
    jsr uci_settle
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    sta uci_tol_last
    lda #0
    sta uci_tol_elapsed
@loop:
    lda UCI_STATUS
    and #(UCI_STAT_REPLY_VALID | UCI_STAT_ERROR)
    bne @ready
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    cmp uci_tol_last
    beq @again
    sta uci_tol_last
    inc uci_tol_elapsed
    lda uci_tol_elapsed
    cmp #UCI_TIMEOUT_TENTHS
    bcc @again
    sec
    rts
@again:
    jmp @loop
@ready:
    clc
    rts

; uci_check_err: C=1 (and clear) if the status ERROR bit is set
uci_check_err:
    lda UCI_STATUS
    and #UCI_STAT_ERROR
    bne @has_err
    clc
    rts
@has_err:
    lda #UCI_CTRL_CLR_ERR
    sta UCI_CONTROL
    jsr uci_settle
    sec
    rts

; uci_drain_resp: discard remaining response data bytes
uci_drain_resp:
    lda UCI_STATUS
    and #UCI_STAT_DATA_AV
    beq @done
    lda UCI_RESP_DATA
    jmp uci_drain_resp
@done:
    rts

; uci_read_resp: read DATA_AV bytes into (resp_ptr) up to resp_max bytes.
; Sets uci_resp_count (LE16).  Uses cz_p2 as the working cursor.
uci_read_resp:
    lda #0
    sta uci_resp_count
    sta uci_resp_count+1
    lda resp_ptr
    sta cz_p2
    lda resp_ptr+1
    sta cz_p2+1
@loop:
    lda uci_resp_count
    cmp resp_max
    lda uci_resp_count+1
    sbc resp_max+1
    bcs @done                  ; count >= max
    lda UCI_STATUS
    and #UCI_STAT_DATA_AV
    beq @done
    lda UCI_RESP_DATA
    ldy #0
    sta (cz_p2),y
    inc cz_p2
    bne @nf
    inc cz_p2+1
@nf:
    inc uci_resp_count
    bne @loop
    inc uci_resp_count+1
    jmp @loop
@done:
    rts

; uci_drain_status: drain the status queue into uci_status_buf (max 63),
; NUL-terminated; uci_status_len = stored length.
uci_drain_status:
    lda #0
    sta uci_status_len
    ldy #0
@loop:
    lda UCI_STATUS
    and #UCI_STAT_STAT_AV
    beq @done
    lda UCI_STATUS_DATA
    cpy #63
    bcs @skip
    sta uci_status_buf,y
    iny
@skip:
    jmp @loop
@done:
    sty uci_status_len
    lda #0
    sta uci_status_buf,y
    rts

; uci_ack: one DATA_ACC pulse ends the transaction and resets both queues
uci_ack:
    lda #UCI_CTRL_DATA_ACC
    sta UCI_CONTROL
    jsr uci_settle
    rts

; uci_xact: finish a command built with uci_begin/uci_put.
;   in : resp_ptr/resp_max set by caller (usually from cz_p0/cz_p1)
;   out: C=0 transaction complete (status in uci_status_buf), C=1 timeout/busy
; Also copies cz_p0->resp_ptr, cz_p1->resp_max at entry.
uci_xact_entry:
    lda cz_p0
    sta resp_ptr
    lda cz_p0+1
    sta resp_ptr+1
    lda cz_p1
    sta resp_max
    lda cz_p1+1
    sta resp_max+1
uci_xact:
    jsr uci_push_wait
    bcs @fail
    jsr uci_check_err
    bcs @fail
    jsr uci_read_resp
    jsr uci_drain_resp
    jsr uci_drain_status
    jsr uci_ack
    clc
    rts
@fail:
    jsr uci_drain_resp
    jsr uci_drain_status
    jsr uci_ack
    lda #0
    sta uci_status_len
    sta uci_status_buf
    sec
    rts

; status predicates: C=1 if uci_status_buf starts with "00" / "01" / "02"
; Clobbers A.
uci_status_is_ok:
    lda #'0'
    ldy #'0'
    jmp uci_status_cmp2
uci_status_is_closed:
    lda #'0'
    ldy #'1'
    jmp uci_status_cmp2
uci_status_is_nodata:
    lda #'0'
    ldy #'2'
uci_status_cmp2:
    sta uci_tmpa
    sty uci_tmpb
    lda uci_status_len
    cmp #2
    bcc @no
    lda uci_status_buf
    cmp uci_tmpa
    bne @no
    lda uci_status_buf+1
    cmp uci_tmpb
    bne @no
    sec
    rts
@no:
    clc
    rts

; ---------------------------------------------------------------------------
; net_open: connect to srv_host:srv_port_num via UCI OPEN_TCP
;   out: A=0 ok (sock_handle set), or OPEN_* code
; ---------------------------------------------------------------------------
net_open:
    lda #$FF
    sta sock_handle
    ; Drop any receive state left over from a previous connection.  The UCI
    ; receive buffer (resp_buf/net_pos/net_len) survives across attempts, so
    ; bytes not consumed by an aborted attempt (TOFU reject, auth failure,
    ; disconnect, timeout) would otherwise be replayed as the first bytes of
    ; the new connection and corrupt the version exchange / packet stream.
    lda #0
    sta net_pos
    sta net_pos+1
    sta net_len
    sta net_len+1
    lda UCI_ID
    cmp #UCI_ID_VALUE
    bne @no_uci
    lda #UCI_CTRL_ABORT
    sta UCI_CONTROL
    jsr uci_settle
    jsr uci_wait_idle
    bcs @timeout
    lda #UCI_TARGET_NETWORK
    jsr uci_begin
    lda #UCI_CMD_TCP_CONNECT
    jsr uci_put
    lda srv_port_num
    jsr uci_put
    lda srv_port_num+1
    jsr uci_put
    lda #<srv_host
    sta cz_p2
    lda #>srv_host
    sta cz_p2+1
@hostloop:
    ldy #0
    lda (cz_p2),y
    jsr uci_put
    cmp #0
    beq @hostdone
    inc cz_p2
    bne @hostloop
    inc cz_p2+1
    jmp @hostloop
@hostdone:
    lda #<uci_buf
    sta cz_p0
    lda #>uci_buf
    sta cz_p0+1
    lda #<64
    sta cz_p1
    lda #>64
    sta cz_p1+1
    jsr uci_xact_entry
    bcs @timeout
    jsr uci_status_is_ok
    bcc @status_bad
    lda uci_resp_count
    beq @nohandle
    lda uci_buf
    sta sock_handle
    jsr rx_idle_reset     ; arm the handshake receive idle timer (c64ssh.s)
    lda #0
    rts
@no_uci:
    lda #OPEN_NO_UCI
    rts
@timeout:
    lda #OPEN_TIMEOUT
    rts
@status_bad:
    lda #OPEN_STATUS
    rts
@nohandle:
    lda #OPEN_NOHANDLE
    rts

; ---------------------------------------------------------------------------
; net_close: best-effort CLOSE_SOCKET; sets sock_handle = $FF
; ---------------------------------------------------------------------------
net_close:
    lda sock_handle
    cmp #$FF
    beq @done
    lda #UCI_TARGET_NETWORK
    jsr uci_begin
    lda #UCI_CMD_SOCKET_CLOSE
    jsr uci_put
    lda sock_handle
    jsr uci_put
    lda #<uci_buf
    sta cz_p0
    lda #>uci_buf
    sta cz_p0+1
    lda #<64
    sta cz_p1
    lda #>64
    sta cz_p1+1
    jsr uci_xact_entry
@done:
    lda #$FF
    sta sock_handle
    ; Invalidate the receive buffer so nothing from this connection can be
    ; read after the socket is closed.
    lda #0
    sta net_pos
    sta net_pos+1
    sta net_len
    sta net_len+1
    rts

; ---------------------------------------------------------------------------
; net_write: write net_wlen bytes from (net_wptr) to the socket
;   out: C=0 ok, C=1 error
; ---------------------------------------------------------------------------
net_write:
    lda net_wlen
    ora net_wlen+1
    bne @go
    jmp @ok
@go:
    ; chunk = min(net_wlen, WRITE_CHUNK)
    lda net_wlen+1
    bne @full
    lda net_wlen
    cmp #WRITE_CHUNK
    bcs @full
    sta uci_tmpa
    sta uci_tmpc
    jmp @have
@full:
    lda #WRITE_CHUNK
    sta uci_tmpa
    sta uci_tmpc
@have:
    lda #UCI_TARGET_NETWORK
    jsr uci_begin
    lda #UCI_CMD_SOCKET_WRITE
    jsr uci_put
    lda sock_handle
    jsr uci_put
    lda net_wptr
    sta cz_p2
    lda net_wptr+1
    sta cz_p2+1
    ldx #0
@bytes:
    ldy #0
    lda (cz_p2),y
    jsr uci_put
    inc cz_p2
    bne @nf
    inc cz_p2+1
@nf:
    inx
    cpx uci_tmpa
    bne @bytes
    lda #<uci_buf
    sta cz_p0
    lda #>uci_buf
    sta cz_p0+1
    lda #<64
    sta cz_p1
    lda #>64
    sta cz_p1+1
    jsr uci_xact_entry
    bcs @err
    jsr uci_status_is_ok
    bcc @err
    lda uci_resp_count
    cmp #2
    bcc @err
    ; sent = LE16 at uci_buf
    lda uci_buf
    sta net_rtmp
    lda uci_buf+1
    sta net_rtmp+1
    lda net_rtmp
    ora net_rtmp+1
    beq @err
    ; sent must fit in the chunk we asked UCI to write.  uci_tmpc holds the
    ; chunk length: uci_status_is_ok above clobbers uci_tmpa.
    lda net_rtmp+1
    bne @err
    lda net_rtmp
    cmp uci_tmpc
    bcc @sent_ok
    bne @err                ; sent > chunk (protocol error)
@sent_ok:
    ; subtract sent from net_wlen, add to net_wptr.  The result stays in X/A
    ; until the borrow is known so an error cannot commit a wrapped net_wlen.
    ; cz_b belongs to the caller (send_keys keeps its byte count there and
    ; net_write runs inside tx_finish), so no cz_* scratch here.
    lda net_wlen
    sec
    sbc net_rtmp
    tax
    lda net_wlen+1
    sbc net_rtmp+1
    bcc @err                ; sent > remaining (protocol error)
    stx net_wlen
    sta net_wlen+1
    lda net_wptr
    clc
    adc net_rtmp
    sta net_wptr
    lda net_wptr+1
    adc net_rtmp+1
    sta net_wptr+1
    jmp net_write
@ok:
    clc
    rts
@err:
    sec
    rts

; ---------------------------------------------------------------------------
; net_poll: one UCI READ_SOCKET transaction (UCI_READ_CHUNK = 256 bytes
; max) into resp_buf.
;   out: A = NET_OK (net_len bytes at resp_buf+2, net_pos=0)
;             NET_NODATA / NET_EOF / NET_ERR
;   resp_buf is preserved across other UCI commands (they use uci_buf), so
;   leftover bytes may stay there while the user types.
; ---------------------------------------------------------------------------
net_poll:
    lda #0
    sta net_pos
    sta net_pos+1
    sta net_len
    sta net_len+1
    lda #UCI_TARGET_NETWORK
    jsr uci_begin
    lda #UCI_CMD_SOCKET_READ
    jsr uci_put
    lda sock_handle
    jsr uci_put
    lda #<UCI_READ_CHUNK
    jsr uci_put
    lda #>UCI_READ_CHUNK
    jsr uci_put
    lda #<resp_buf
    sta cz_p0
    lda #>resp_buf
    sta cz_p0+1
    lda #<RESP_BUF_SIZE
    sta cz_p1
    lda #>RESP_BUF_SIZE
    sta cz_p1+1
    jsr uci_xact_entry
    bcc @x1
    jmp @err
@x1:
    jsr uci_status_is_closed
    bcc @not_eof
    jmp @eof
@not_eof:
    jsr uci_status_is_nodata
    bcc @not_nodata
    jmp @nodata
@not_nodata:
    jsr uci_status_is_ok
    bcs @is_ok
    jmp @err
@is_ok:
    lda uci_resp_count
    cmp #2
    lda uci_resp_count+1
    sbc #0
    bcs @x2
    jmp @nodata
@x2:
    ; count = LE16 at resp_buf[0..1]
    lda resp_buf
    sta net_len
    lda resp_buf+1
    sta net_len+1
    lda net_len
    and net_len+1
    cmp #$FF
    bne @not_ffff
    lda net_len
    cmp #$FF
    bne @not_ffff
    jmp @nodata
@not_ffff:
    ; clamp to (uci_resp_count - 2)
    lda uci_resp_count
    sec
    sbc #2
    sta net_rtmp
    lda uci_resp_count+1
    sbc #0
    sta net_rtmp+1
    lda net_len
    cmp net_rtmp
    lda net_len+1
    sbc net_rtmp+1
    bcc @min_ok
    lda net_rtmp
    sta net_len
    lda net_rtmp+1
    sta net_len+1
@min_ok:
    ; clamp to UCI_READ_CHUNK (256)
    lda net_len+1
    cmp #>UCI_READ_CHUNK
    bcc @cap_ok
    bne @cap
    lda net_len
    beq @cap_ok
@cap:
    lda #0
    sta net_len
    lda #>UCI_READ_CHUNK
    sta net_len+1
@cap_ok:
    lda net_len
    ora net_len+1
    beq @nodata
    lda #NET_OK
    rts
@nodata:
    lda #NET_NODATA
    rts
@eof:
    lda #NET_EOF
    rts
@err:
    lda #NET_ERR
    rts

; ---------------------------------------------------------------------------
; net_random: UCI GET_RANDOM ($03 $20 <len_le16>)
;   in : cz_p0 = destination pointer, cz_p1 = length (1..512)
;   out: C=0 ok (exactly len bytes written), C=1 unavailable/error
; ---------------------------------------------------------------------------
net_random:
    lda cz_p1+1
    bne @range_bad
    lda cz_p1
    beq @range_bad
    lda #UCI_TARGET_NETWORK
    jsr uci_begin
    lda #UCI_CMD_GET_RANDOM
    jsr uci_put
    lda cz_p1
    jsr uci_put
    lda cz_p1+1
    jsr uci_put
    jsr uci_xact_entry
    bcs @fail
    jsr uci_status_is_ok
    bcc @fail
    lda uci_resp_count
    cmp cz_p1
    bne @fail
    lda uci_resp_count+1
    cmp cz_p1+1
    bne @fail
    clc
    rts
@range_bad:
@fail:
    sec
    rts

; ---------------------------------------------------------------------------
; rng_fill: fill rng_len bytes at (rng_dst) with random data.
;   1. UCI GET_RANDOM (hardware ESP32 RNG; requires WiFi enabled on C64U)
;   2. fallback: SHA-256 expansion of SID/CIA/VIC entropy (weak; for setups
;      with no UCI entropy source)
;   out: C=0 ok, C=1 failure (never happens: fallback always produces bytes)
; ---------------------------------------------------------------------------
rng_fill:
    lda rng_dst
    sta cz_p0
    lda rng_dst+1
    sta cz_p0+1
    lda rng_len
    sta cz_p1
    lda rng_len+1
    sta cz_p1+1
    jsr net_random
    bcs @fallback
    jmp @done
@fallback:

    ; ---- fallback entropy: SID noise + CIA TOD + VIC raster ----
    lda #$FF
    sta SID_FREQ3_LO
    sta SID_FREQ3_HI
    lda #$81                ; noise waveform, gate on
    sta SID_CTRL3
    ldy #0
@ent:
    lda SID_OSC3
    ldx #4                  ; variable delay to decorrelate reads
@dly:
    dex
    bne @dly
    eor VIC_D012
    eor CIA_TOD_TENTHS
    sta rng_seed,y
    iny
    cpy #32
    bne @ent
    ; switch voice 3 back off so the fallback leaves the SID silent
    lda #0
    sta SID_CTRL3
    sta SID_FREQ3_LO
    sta SID_FREQ3_HI
    ; mix in a few more volatile bytes
    lda CIA_TOD_SEC
    eor rng_seed+0
    sta rng_seed+0
    lda CIA_TOD_MIN
    eor rng_seed+7
    sta rng_seed+7
    lda CIA_TOD_HOUR
    eor rng_seed+15
    sta rng_seed+15
    lda VIC_D011
    eor rng_seed+23
    sta rng_seed+23

    lda #0
    sta rng_ctr
@blk:
    lda rng_len
    ora rng_len+1
    beq @done_ok
    jsr sha256_init
    lda #<rng_seed
    sta sha2_src
    lda #>rng_seed
    sta sha2_src+1
    lda #32
    sta sha2_len
    lda #0
    sta sha2_len+1
    jsr sha256_update
    jsr sha256_final
    ; copy min(32, rng_len) bytes from sha256_digest to (rng_dst)
    ldx #0
@cp:
    lda rng_len
    ora rng_len+1
    beq @blk_done
    lda sha256_digest,x
    ldy #0
    ; indirect store via cz_p2
    pha
    lda rng_dst
    sta cz_p2
    lda rng_dst+1
    sta cz_p2+1
    pla
    sta (cz_p2),y
    inc rng_dst
    bne @nc
    inc rng_dst+1
@nc:
    lda rng_len
    bne @dl
    dec rng_len+1
@dl:
    dec rng_len
    inx
    cpx #32
    bne @cp
@blk_done:
    ; next seed block = digest with counter mixed in
    ldx #0
@seeds:
    lda sha256_digest,x
    sta rng_seed,x
    inx
    cpx #32
    bne @seeds
    inc rng_ctr
    lda rng_ctr
    eor rng_seed+0
    sta rng_seed+0
    jmp @blk
@done_ok:
    clc
    rts
@done:
    clc
    rts
