; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; c64ssh.s - C64SSH client main: boot, profile menu, handshake, session loop
;
; Flow: 80-col display-profile chooser (40-col: none) -> login form (server
; IPv4 + port, user, password; the boot screen in the 40-col build) ->
; UCI/REU checks -> crypto init (mul tables + cached or rebuilt P-256 comb)
; -> random ephemeral key/cookie -> net_open -> version exchange -> KEX
; (curve25519-sha256, ECDSA host key, chacha20-poly1305@openssh.com) + TOFU
; fingerprint prompt -> NEWKEYS -> service + password auth (the public-key
; path is kept in ssh_pubkey.s but hidden: lg_method is forced to password)
; -> session channel + pty-req + shell -> interactive loop (terminal +
; keyboard + channel window accounting).
; The login form edits the server IPv4 address and TCP port at runtime
; (srv_host / srv_port_num in login.s); ssh_config.inc only supplies the
; boot defaults.  After a session ends the 40-col build returns to the login
; form (fields kept) and the 80-col build returns to the profile chooser.
;
; Return codes (run_connection): 0 clean disconnect, 1 no UCI, 2 open
; failed, 3 version exchange failed, 4 KEX/host key failed, 5 host key
; rejected, 6 auth failed, 7 channel failed, 8 MAC error, 9 protocol/net
; error, 10 server disconnect/rekey, 11 invalid user key, 12 no REU.
; The UCI and REU checks live in hwcheck.s (check_prereqs).
; ===========================================================================

.include "ssh_defs.inc"
.include "ssh_config.inc"

.import render_init, render_profile, render_dirty
.import term_init, term_feed_buf, term_putc, t_puts, term_clear_home
.import term_session_bar
.import sb_start, sb_stop, sb_feed, sb_keys
.import t_pp, t_inp, t_inlen, t_cols
.import kbd_init, kbd_scan, kbd_get, kbd_wait_ascii, kbd_disc
.ifndef BUILD40
.import amber_apply, amber_release      ; 80-column build only (amber CRT)
.endif
.import hw_init, check_prereqs
.ifndef BUILD40
.import print_menu
.endif
.import net_open, net_close, net_write, net_poll, rng_fill
.import net_pos, net_len, resp_buf, net_wptr, net_wlen
.import transport_recv, transport_send, transport_reset, ts_ptr, ts_len
.import rx_msg, rx_payoff, rx_paylen, rx_seq, rx_enc, tx_seq, tx_enc
.import keys, session_id, tx_buf, ic_buf, ks_buf, ks_len
.import vs_buf, vs_len
.import x25_priv_copy, kex_cookie, kex_flags, kex_err
.import auth_user, auth_priv, pubkey_blob, pubkey_blob_len
.import hostkey_hash, hostkey_b64
.import rng_dst, rng_len, rng_seed
.import srv_chan, rem_win, rem_maxpkt, loc_win, sess_end, err_code, auth_done
.import kbd_qlen, kbd_q
.import net_to_last, net_to_cnt
.import bss_start, sock_handle
.import mul_tables_init, ec_precompute_256
.import comb_cache_valid, comb_cache_store
.import sha256_init, sha256_update, sha256_final, sha256_digest
.importzp sha2_src, sha2_len
.import ssh_kex_reset, ssh_kex_set_server_version
.import ssh_kex_build_kexinit, ssh_kex_parse_kexinit
.import ssh_kex_ecdh_prepare, ssh_kex_ecdh_init, ssh_kex_ecdh_reply, ssh_kex_build_newkeys
.import ssh_kex_derive_transport_keys
.import ssh_pubkey_prepare, ssh_pubkey_build_request
.import login_init, login_edit, login_build_request
.import kh_prompt
.import lg_method
.import str_ver_client
.import w_u8, w_len32, w_str, w_cstr, w_mem, r_u8, r_u32, r_str
.import mem_copy
.importzp wp, rp, rend, srcp, dstp, len16, val32, strp, strl
.importzp inptr, inlen, tx_len
.importzp cz_a, cz_b, cz_c, cz_d, cz_e, cz_p0, cz_p1, cz_p2, cz_cur
.importzp sb_mode

.export ssh_user_str, ssh_key_d, srv_host, srv_port
.ifndef BUILD40
.export s_menu, s_menu_choice
.endif

SSH_MSG_CHANNEL_OPEN           = 90
SSH_MSG_CHANNEL_OPEN_CONFIRM   = 91
SSH_MSG_CHANNEL_OPEN_FAILURE   = 92
SSH_MSG_CHANNEL_WINDOW_ADJUST  = 93
SSH_MSG_CHANNEL_DATA           = 94
SSH_MSG_CHANNEL_EXTENDED_DATA  = 95
SSH_MSG_CHANNEL_EOF            = 96
SSH_MSG_CHANNEL_CLOSE          = 97
SSH_MSG_CHANNEL_REQUEST        = 98
SSH_MSG_CHANNEL_SUCCESS        = 99
SSH_MSG_CHANNEL_FAILURE        = 100
SSH_MSG_GLOBAL_REQUEST         = 80
SSH_MSG_REQUEST_SUCCESS        = 81
SSH_MSG_REQUEST_FAILURE        = 82

RX_OK      = 0
RX_NODATA  = 1
RX_EOF     = 2
RX_ERR     = 3
RX_BADAUTH = 4
RX_BADPKT  = 5
NET_OK     = 0
NET_NODATA = 1            ; same as ssh_net.s NET_NODATA (imported equates
                          ; cannot be used as immediates)
NET_EOF    = 2            ; returned by rx_wait_poll on the idle timeout

.export rx_idle_reset, rx_idle_expired, rx_wait_poll   ; CLIENT_HIGH

UCI_ID       = $DF1D
UCI_ID_VALUE = $C9

.segment "LOADADDR"
    .word $0801

; ---------------------------------------------------------------------------
; BOOT: BASIC stub (10 SYS 2061), banking, vector install, BSS zeroing.
; Lives in LOW so it is reachable before and after ROM banking.
; ---------------------------------------------------------------------------
.segment "BOOT"
basic_stub:
    .byte $0B, $08, $0A, $00, $9E, $32, $30, $36, $31, $00, $00, $00
start:
    sei
    cld
    ldx #$FF
    txs
    ; CPU port ($01) = $35: LORAM=1, HIRAM=0, CHAREN=1
    ;   $A000-$BFFF  RAM  (with HIRAM=0 the PLA keeps BASIC banked out) - BANK
    ;   $D000-$DFFF  I/O  (VIC, CIA, REU, UCI, $D031)                   - CHAREN=1
    ;   $E000-$FFFF  RAM  (BSS, vectors)
    ; Do NOT use $34 here: with LORAM=0 and HIRAM=0 CHAREN is ignored and the
    ; whole I/O area becomes plain RAM, so every VIC/CIA/REU/UCI access below
    ; (and in the client: keyboard, network, palette, turbo) silently hits RAM
    ; and the screen keeps whatever state the loader left behind.  Set this
    ; first, before the CIA accesses.
    lda #$35
    sta $01
    lda #$7F
    sta $DC0D
    sta $DD0D
    lda $DC0D
    lda $DD0D
    ; CIA1: port A output (keyboard columns), port B input (rows)
    lda #$FF
    sta $DC02
    lda #$00
    sta $DC03
    lda #$FF
    sta $DC00
    ; start the CIA1 time-of-day clock (it is halted after reset on real
    ; hardware; keyboard repeat and the UCI timeouts count TOD tenths)
    lda $DC0F
    and #$7F              ; CRB bit 7 = 0: TOD writes go to the clock
    sta $DC0F
    lda #$01
    sta $DC0B             ; hours (also selects 24-hour mode)
    lda #0
    sta $DC0A             ; minutes
    sta $DC09             ; seconds
    sta $DC08             ; tenths: starts the clock
    ; 64 MHz turbo + badline/sprite CPU stalls disabled
    lda #$8F
    sta $D031
    ; ($01 was set to $35 at the top of the stub: I/O stays visible,
    ; $A000-$BFFF and $E000-$FFFF are RAM)
    ; NMI/IRQ vectors -> isr_rti
    lda #<isr_rti
    sta $FFFA
    lda #>isr_rti
    sta $FFFB
    lda #<isr_rti
    sta $FFFE
    lda #>isr_rti
    sta $FFFF
    ; zero BSS2 ($0200..$03FF: small state variables)
    ldx #0
    lda #0
@z2:
    sta $0200,x
    sta $0300,x
    inx
    bne @z2
    ; zero BSS ($E000..$FFF9: grid, packet buffers, crypto union)
    lda #<bss_start
    sta cz_p0
    lda #>bss_start
    sta cz_p0+1
@z:
    ldy #0
    lda #0
    sta (cz_p0),y
    inc cz_p0
    bne @zc
    inc cz_p0+1
@zc:
    lda cz_p0+1
    cmp #$FF
    bne @z
    lda cz_p0
    cmp #$FA
    bne @z
    jmp client_main

isr_rti:
    rti

; ---------------------------------------------------------------------------
; main code
; ---------------------------------------------------------------------------
.segment "CLIENT_LOW"

.macro PUTS label
    lda #<label
    sta t_pp
    lda #>label
    sta t_pp+1
    jsr t_puts
.endmacro

.segment "BSS_APP"
lib_ready: .res 1

.segment "CLIENT_LOW"

; ---------------------------------------------------------------------------
; client_main
; ---------------------------------------------------------------------------
client_main:
    jsr render_init
    jsr hw_init
    jsr kbd_init
    jsr login_init
    lda #0
    sta lib_ready

.ifdef BUILD40
    lda #0                ; 40-column colour build: its only profile
    jsr select_profile
    jmp login_flow        ; boot straight into the login form
.else
menu_loop:
    lda #1                ; 80-column build boots into 80x25 green
    jsr select_profile
    jsr print_menu
    jsr render_dirty
@key:
    jsr kbd_wait_ascii
    bcc @key
    cmp #'2'              ; 2/3/4 = 80x25 green/amber/white
    bcc @key
    cmp #'4'+1
    bcs @key
    sec
    sbc #'1'              ; '2'..'4' -> profile 1..3
    jsr select_profile
.endif
login_flow:
    jsr login_edit
    jsr run_connection
    jsr show_result
.ifdef BUILD40
    jmp login_flow        ; back to the login form (fields kept)
.else
    jmp menu_loop         ; back to the profile chooser
.endif

; select_profile: profile number in A (40 build: 0; 80 build: 1 green,
; 2 amber, 3 white)
select_profile:
.ifdef BUILD40
    lda #0
    sta cz_a
    jsr render_profile
    jsr term_clear_home
    jmp render_dirty
.else
    sta cz_a
    cmp #2
    beq @amber
    jsr amber_release
    jmp @go
@amber:
    jsr amber_apply
@go:
    lda cz_a
    jsr render_profile
    jsr term_clear_home
    jsr render_dirty
    rts
.endif

; ---------------------------------------------------------------------------
; show_result: A = result code; print message, wait for a key
; (CLIENT_BANK: BANK keeps the LOW area free for the menu/connection code)
; ---------------------------------------------------------------------------
.segment "CLIENT_BANK"

; ---------------------------------------------------------------------------
; w_u32_win64k: CHANNEL_OPEN initial window 65536 (0x00010000), big-endian
; 00 01 00 00, matching loc_win (local window accounting starts at 65536 and
; sends CHANNEL_WINDOW_ADJUST when it drops below 32768).
; w_u32 can only encode 00 00 A X (16 bits); the old "lda #1 / ldx #0 /
; jsr w_u32" sent 00 00 01 00 = 256, so the server could only send 256 bytes
; to the channel and then stalled waiting for a WINDOW_ADJUST the client
; never sent (fish's startup output is >256 bytes).
; ---------------------------------------------------------------------------
w_u32_win64k:
    lda #0
    jsr w_u8
    lda #1
    jsr w_u8
    lda #0
    jsr w_u8
    lda #0
    jmp w_u8

show_result:
    sta cz_a
    jsr sb_stop
    jsr term_clear_home
    PUTS s_res_hdr
    lda cz_a
    cmp #13
    bcc @ok
    lda #9
@ok:
    asl a
    tax
    lda r_messages,x
    sta t_pp
    lda r_messages+1,x
    sta t_pp+1
    jsr t_puts
    PUTS s_press_key
    jsr render_dirty
@wait:
    jsr kbd_wait_ascii
    bcc @wait
    rts

; ---------------------------------------------------------------------------
; run_connection: one full connection attempt; returns A = result code
; ---------------------------------------------------------------------------
.segment "CLIENT_LOW"
run_connection:
    jsr term_clear_home
    PUTS s_hdr
    lda #<srv_host
    sta t_pp
    lda #>srv_host
    sta t_pp+1
    jsr t_puts
    lda #':'
    jsr term_putc
    lda #<srv_port
    sta t_pp
    lda #>srv_port
    sta t_pp+1
    jsr t_puts
    PUTS s_connecting
    jsr render_dirty
    ; UCI and REU usable? (A = 0, or the result code to return)
    jsr check_prereqs
    beq @uci_ok
    jmp @ret
@uci_ok:
    ; Build the deterministic comb table only when no valid REU cache exists.
    jsr crypto_init
    ; private key for public-key authentication (the user name lives in
    ; auth_user and is edited in the connection settings screen)
    ldx #31
@ck:
    lda ssh_key_d,x
    sta auth_priv,x
    dex
    bpl @ck
    ; public-key mode derives C64SSH's public key (~12 s); password mode
    ; skips the derivation and the key is never used
    lda lg_method
    bne @prep_ok
    PUTS s_key
    jsr render_dirty
    jsr ssh_pubkey_prepare
    bcc @prep_ok
    jmp @key_err
@prep_ok:
    ; 48 random bytes: x25_priv_copy (32) + kex_cookie (16), contiguous
    lda #<x25_priv_copy
    sta rng_dst
    lda #>x25_priv_copy
    sta rng_dst+1
    lda #48
    sta rng_len
    lda #0
    sta rng_len+1
    jsr rng_fill
    ; Compute our ephemeral public key Q_C BEFORE the TCP connection: X25519
    ; base-point scalar multiplication takes ~7 s at 64 MHz and would
    ; otherwise run inside the server's LoginGraceTime window (OpenSSH closes
    ; a connection whose authentication has not finished in time; some
    ; servers set LoginGraceTime 20).
    PUTS s_kex
    jsr render_dirty
    jsr ssh_kex_ecdh_prepare
    ; open TCP socket (fresh per-connection transport state: seq 0, plaintext
    ; until this connection's NEWKEYS)
    PUTS s_open
    jsr render_dirty
    jsr transport_reset
    jsr net_open
    cmp #0
    beq @opened
    lda #2
    jmp @ret
@opened:
    jsr version_exchange
    bcc @ver_ok
    lda #3
    jmp @ret
@ver_ok:
    jsr kex_phase
    bcs @ret
    PUTS s_auth
    jsr render_dirty
    jsr auth_phase
    bcs @ret
    ; authentication done: BSS_UNION is dead, let transport_recv accept
    ; large post-auth packets (hostkeys-00 GLOBAL_REQUEST from OpenSSH 10.6)
    lda #1
    sta auth_done
    ; interactive session: command bar in grid row 0, terminal in rows 1..24.
    ; Set the session screen up BEFORE channel_phase: wait_chan_reply feeds
    ; channel data that arrives with the pty-req/shell replies to the terminal
    ; (OpenSSH can send the shell's first output before/with the reply), and
    ; a term_clear_home after channel_phase erased that first prompt.
    jsr term_clear_home
    jsr term_session_bar
    jsr sb_start               ; detect the REU size, reset the scrollback ring
    jsr channel_phase
    bcs @ret
    jsr session_loop
    jmp @ret
@key_err:
    lda #11
@ret:
    sta cz_a
    jsr net_close
    lda cz_a
    rts

; ---------------------------------------------------------------------------
; crypto_init: one table initialization per PRG run, with REU persistence
; across PRG runs.  Kept in HIGH to leave the always-accessible LOW area small.
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGH"
crypto_init:
    lda lib_ready
    bne @done
    jsr mul_tables_init
    jsr comb_cache_valid
    bcc @cache_hit
    PUTS s_crypto
    jsr render_dirty
    jsr ec_precompute_256
    jsr comb_cache_store
    jmp @cache_done
@cache_hit:
    PUTS s_cached
    jsr render_dirty
@cache_done:
    lda #1
    sta lib_ready
@done:
    rts

; ---------------------------------------------------------------------------
; handshake receive idle timer (CLIENT_HIGH: BANK is full in the 80-col build)
;   RX_IDLE_TENTHS: how long a handshake/auth/channel wait may go without
;   receiving a single byte before the attempt is abandoned.  The C64
;   Ultimate's TCP stack keeps reporting "02,NO DATA" for a connection the
;   far end has already dropped (e.g. sshd's LoginGraceTime expiring while
;   the user sits at the TOFU prompt), so without this the client waits
;   forever at "Authenticating...".  600 tenths = 60 s.
;   rx_idle_reset    arm/restart: called by net_open and at each recv_msg
;   rx_idle_expired  C=1 once RX_IDLE_TENTHS tenths passed with no data
;   rx_wait_poll     net_poll + the timeout, for byte-at-a-time readers
;                    (net_getc): NET_NODATA only while the timer is running,
;                    NET_EOF once it expires.
; ---------------------------------------------------------------------------
RX_IDLE_TENTHS = 600
CIA_TOD_TENTHS = $DC08
CIA_TOD_HOUR   = $DC0B
rx_idle_reset:
    lda CIA_TOD_HOUR      ; reading hours latches tenths
    lda CIA_TOD_TENTHS
    and #$0F
    sta net_to_last
    lda #0
    sta net_to_cnt
    sta net_to_cnt+1
    rts

rx_idle_expired:
    lda CIA_TOD_HOUR
    lda CIA_TOD_TENTHS
    and #$0F
    cmp net_to_last
    beq @no
    sta net_to_last
    inc net_to_cnt
    bne @chk
    inc net_to_cnt+1
@chk:
    lda net_to_cnt+1
    cmp #>RX_IDLE_TENTHS
    bcc @no
    bne @yes
    lda net_to_cnt
    cmp #<RX_IDLE_TENTHS
    bcc @no
@yes:
    sec
    rts
@no:
    clc
    rts

rx_wait_poll:
    jsr net_poll
    cmp #NET_NODATA
    bne @have
    jsr rx_idle_expired     ; clobbers A: rebuild the status below
    bcs @expired
    lda #NET_NODATA
    rts
@expired:
    lda #NET_EOF
    rts
@have:
    pha
    jsr rx_idle_reset     ; progress: restart the idle window
    pla
    rts

.segment "CLIENT_LOW"

; ---------------------------------------------------------------------------
; low-level helpers
; ---------------------------------------------------------------------------
tx_begin:
    lda #<tx_buf
    sta wp
    lda #>tx_buf
    sta wp+1
    rts

tx_finish:
    lda wp
    sec
    sbc #<tx_buf
    sta tx_len
    lda wp+1
    sbc #>tx_buf
    sta tx_len+1
send_tx:
    lda #<tx_buf
    sta ts_ptr
    lda #>tx_buf
    sta ts_ptr+1
    lda tx_len
    sta ts_len
    lda tx_len+1
    sta ts_len+1
    jmp transport_send

; w_u32: A = high byte of low word, X = low byte -> 00 00 A X
w_u32:
    pha
    lda #0
    jsr w_u8
    jsr w_u8
    pla
    jsr w_u8
    txa
    jmp w_u8

; w_le4p: write 4-byte little-endian value at (cz_p2) as big-endian uint32
w_le4p:
    ldx #3
@l:
    txa
    tay
    lda (cz_p2),y
    jsr w_u8
    dex
    bpl @l
    rts

; sav_le4: copy val32 (big-endian) reversed to 4 bytes at (cz_p2)
sav_le4:
    ldy #0
    ldx #3
@l:
    lda val32,x
    sta (cz_p2),y
    iny
    dex
    bpl @l
    rts

set_inptr:
    lda rx_payoff
    sta inptr
    lda rx_payoff+1
    sta inptr+1
    lda rx_paylen
    sta inlen
    lda rx_paylen+1
    sta inlen+1
    rts

set_rp:
    lda rx_payoff
    clc
    adc #1
    sta rp
    lda rx_payoff+1
    adc #0
    sta rp+1
    lda rx_payoff
    clc
    adc rx_paylen
    sta rend
    lda rx_payoff+1
    adc rx_paylen+1
    sta rend+1
    rts

; recv_msg: receive next non-IGNORE/DEBUG packet; returns A=0 ok, else
; 1 EOF, 2 disconnect, 3 MAC error, 4 net/protocol error
recv_msg:
    jsr rx_idle_reset     ; a long local computation may precede this wait
@again:
    jsr transport_recv
    cmp #RX_OK
    beq @ok
    cmp #RX_NODATA
    bne @not_nd
    jsr rx_idle_expired   ; C=1: nothing received for RX_IDLE_TENTHS (60 s)
    bcc @again
    lda #4                ; dead/silent server: report a protocol/net error
    rts
@not_nd:
    cmp #RX_EOF
    beq @eof
    cmp #RX_BADAUTH
    beq @badauth
    lda #4
    rts
@ok:
    lda rx_msg
    cmp #SSH_MSG_IGNORE
    beq @again
    cmp #SSH_MSG_DEBUG
    beq @again
    cmp #SSH_MSG_DISCONNECT
    beq @disc
    lda #0
    rts
@eof:
    lda #1
    rts
@disc:
    lda #2
    rts
@badauth:
    lda #3
    rts

; recv_fail: map recv_msg error code in A to a result code in A
recv_fail:
    cmp #3
    bne @other
    lda #8
    rts
@other:
    lda #9
    rts

; ---------------------------------------------------------------------------
; version exchange (RFC 4253 section 4.2)
; ---------------------------------------------------------------------------
var_line: .byte "SSH-2.0-C64U_SSH_0.4.13", $0D, $0A
var_line_e:

; net_getc: read one raw byte from the socket; C=1 on EOF/error
; Y is preserved: read_srv_line indexes vs_buf with it across calls, while
; net_poll (status helpers, indirect loads) clobbers Y.
net_getc:
    tya
    pha
@chk:
    lda net_pos+1
    cmp net_len+1
    bcc @avail
    bne @poll
    lda net_pos
    cmp net_len
    bcc @avail
@poll:
    ; wait for the peer: READ_SOCKET reports NET_NODATA until bytes arrive
    ; (rx_wait_poll adds the handshake idle timeout -> NET_EOF)
    jsr rx_wait_poll
    cmp #NET_OK
    beq @avail
    cmp #NET_NODATA
    beq @poll
    pla
    tay
    sec
    rts
@avail:
    lda net_pos
    clc
    adc #<(resp_buf+2)
    sta cz_p0
    lda net_pos+1
    adc #>(resp_buf+2)
    sta cz_p0+1
    ldy #0
    lda (cz_p0),y
    sta cz_p1
    pla
    tay
    inc net_pos
    bne @nc
    inc net_pos+1
@nc:
    lda cz_p1
    clc
    rts
@fail:
    sec
    rts

; read_srv_line: read a CRLF/LF-terminated line into vs_buf/vs_len
read_srv_line:
    ldy #0
@l:
    jsr net_getc
    bcs @fail
    cmp #$0A
    beq @eol
    cmp #$0D
    beq @l
    cpy #254
    bcs @l
    sta vs_buf,y
    iny
    bne @l
@eol:
    lda #0
    sta vs_buf,y
    sty vs_len
    lda #0
    sta vs_len+1
    clc
    rts
@fail:
    sec
    rts

version_exchange:
    ; send client banner
    lda #<var_line
    sta net_wptr
    lda #>var_line
    sta net_wptr+1
    lda #<(var_line_e-var_line)
    sta net_wlen
    lda #0
    sta net_wlen+1
    jsr net_write
    bcs @fail
@vl:
    jsr read_srv_line
    bcs @fail
    lda vs_len
    cmp #4
    bcc @vl
    lda vs_buf
    cmp #'S'
    bne @vl
    lda vs_buf+1
    cmp #'S'
    bne @vl
    lda vs_buf+2
    cmp #'H'
    bne @vl
    lda vs_buf+3
    cmp #'-'
    bne @vl
    lda #<vs_buf
    sta inptr
    lda #>vs_buf
    sta inptr+1
    lda vs_len
    sta inlen
    lda vs_len+1
    sta inlen+1
    jsr ssh_kex_set_server_version
    bcs @fail
    clc
    rts
@fail:
    sec
    rts

; ---------------------------------------------------------------------------
; kex_phase: KEXINIT, ECDH, host key verify, TOFU prompt, NEWKEYS, KDF
; ---------------------------------------------------------------------------
kex_phase:
    jsr ssh_kex_reset
    jsr ssh_kex_build_kexinit
    jsr send_tx
    bcc @ki_sent
    jmp @net_err
@ki_sent:
@wait_ki:
    jsr recv_msg
    beq @ki_recv
    jmp @recv_err
@ki_recv:
    lda rx_msg
    cmp #SSH_MSG_KEXINIT
    beq @got_ki
    jmp @wait_ki
@got_ki:
    jsr set_inptr
    jsr ssh_kex_parse_kexinit
    bcc :+
    jmp @alg_err
:
    jsr ssh_kex_ecdh_init
    bcc :+
    jmp @alg_err
:
    jsr send_tx
    bcc :+
    jmp @net_err
:
    lda kex_flags
    and #8                 ; first_kex_packet_follows with a wrong guess?
    beq @wait_rep
    jsr recv_msg           ; RFC 4253 7.1: ignore the server's guessed packet
    bne @recv_err
@wait_rep:
    jsr recv_msg
    bne @recv_err
    lda rx_msg
    cmp #SSH_MSG_KEX_ECDH_REPLY
    beq @got_rep
    jmp @wait_rep
@got_rep:
    jsr set_inptr
    jsr ssh_kex_ecdh_reply
    bcs @alg_err
    jsr tofu_prompt
    bcs @rejected
    jsr ssh_kex_build_newkeys
    jsr send_tx
    bcs @net_err
    ; strict KEX: reset tx seq, then enable tx encryption
    lda kex_flags
    and #1
    beq @tx_plain
    lda #0
    sta tx_seq
    sta tx_seq+1
    sta tx_seq+2
    sta tx_seq+3
@tx_plain:
    lda #1
    sta tx_enc
@wait_nk:
    jsr recv_msg
    bne @recv_err
    lda rx_msg
    cmp #SSH_MSG_NEWKEYS
    beq @got_nk
    jmp @wait_nk
@got_nk:
    lda kex_flags
    and #1
    beq @rx_plain
    lda #0
    sta rx_seq
    sta rx_seq+1
    sta rx_seq+2
    sta rx_seq+3
@rx_plain:
    lda #1
    sta rx_enc
    jsr ssh_kex_derive_transport_keys
    clc
    rts
@alg_err:
    lda #4
    sec
    rts
@rejected:
    lda #5
    sec
    rts
@net_err:
    lda #9
    sec
    rts
@recv_err:
    jsr recv_fail
    sec
    rts

; ---------------------------------------------------------------------------
; TOFU host-key fingerprint prompt
; ---------------------------------------------------------------------------
tofu_prompt:
    jsr sha256_init
    lda #<ks_buf
    sta sha2_src
    lda #>ks_buf
    sta sha2_src+1
    lda ks_len
    sta sha2_len
    lda ks_len+1
    sta sha2_len+1
    jsr sha256_update
    jsr sha256_final
    ; hostkey_hash = sha256_digest
    lda #<sha256_digest
    sta srcp
    lda #>sha256_digest
    sta srcp+1
    lda #<hostkey_hash
    sta dstp
    lda #>hostkey_hash
    sta dstp+1
    lda #32
    sta len16
    lda #0
    sta len16+1
    jsr mem_copy
    jsr base64_32
    jsr term_clear_home
    PUTS s_tofu1
    lda #<hostkey_b64
    sta t_pp
    lda #>hostkey_b64
    sta t_pp+1
    jsr t_puts
    ; known-host memory (REU bank 3) + prompt: a host:port whose key was
    ; accepted before does not prompt again; a changed key warns first;
    ; C=0 accept, C=1 reject (hostkeys.s kh_prompt)
    jmp kh_prompt

; ---------------------------------------------------------------------------
; base64 of the 32-byte hostkey_hash -> hostkey_b64 (43 chars + NUL)
; ---------------------------------------------------------------------------
base64_32:
    lda #<hostkey_hash
    sta cz_p0
    lda #>hostkey_hash
    sta cz_p0+1
    lda #<hostkey_b64
    sta cz_p1
    lda #>hostkey_b64
    sta cz_p1+1
    lda #10
    sta cz_a
@grp:
    jsr b64_triple
    dec cz_a
    bne @grp
    ; last 2 bytes
    ldy #0
    lda (cz_p0),y
    sta cz_b
    iny
    lda (cz_p0),y
    sta cz_c
    lda cz_b
    lsr a
    lsr a
    jsr b64_put
    lda cz_b
    and #3
    asl a
    asl a
    asl a
    asl a
    sta cz_e
    lda cz_c
    lsr a
    lsr a
    lsr a
    lsr a
    ora cz_e
    jsr b64_put
    lda cz_c
    and #15
    asl a
    asl a
    jsr b64_put
    ldy #0
    lda #0
    sta (cz_p1),y
    rts

b64_triple:
    ldy #0
    lda (cz_p0),y
    sta cz_b
    iny
    lda (cz_p0),y
    sta cz_c
    iny
    lda (cz_p0),y
    sta cz_d
    lda cz_p0
    clc
    adc #3
    sta cz_p0
    bcc @nc
    inc cz_p0+1
@nc:
    lda cz_b
    lsr a
    lsr a
    jsr b64_put
    lda cz_b
    and #3
    asl a
    asl a
    asl a
    asl a
    sta cz_e
    lda cz_c
    lsr a
    lsr a
    lsr a
    lsr a
    ora cz_e
    jsr b64_put
    lda cz_c
    and #15
    asl a
    asl a
    sta cz_e
    lda cz_d
    lsr a
    lsr a
    lsr a
    lsr a
    lsr a
    lsr a
    ora cz_e
    jsr b64_put
    lda cz_d
    and #63
    jsr b64_put
    rts

b64_put:
    tax
    lda b64tab,x
    ldy #0
    sta (cz_p1),y
    inc cz_p1
    bne @nc
    inc cz_p1+1
@nc:
    rts

; ---------------------------------------------------------------------------
; auth_phase: service request + public-key authentication
; ---------------------------------------------------------------------------
auth_phase:
    jsr tx_begin
    lda #SSH_MSG_SERVICE_REQUEST
    jsr w_u8
    lda #<s_userauth
    sta srcp
    lda #>s_userauth
    sta srcp+1
    jsr w_cstr
    jsr tx_finish
    bcs @net_err
@svc_wait:
    jsr recv_msg
    bne @recv_err
    lda rx_msg
    cmp #SSH_MSG_SERVICE_ACCEPT
    beq @svc_ok
    jmp @svc_wait
@svc_ok:
    lda lg_method
    bne @pw_req
    jsr ssh_pubkey_build_request
    bcs @key_err
    jmp @auth_send
@pw_req:
    jsr login_build_request
@auth_send:
    jsr send_tx
    bcs @net_err
@auth_wait:
    jsr recv_msg
    bne @recv_err
    lda rx_msg
    cmp #SSH_MSG_USERAUTH_SUCCESS
    beq @ok
    cmp #SSH_MSG_USERAUTH_FAILURE
    beq @auth_fail
    cmp #SSH_MSG_USERAUTH_PK_OK   ; 60 = PASSWD_CHANGEREQ in password mode
    bne @auth_wait
    lda lg_method
    beq @auth_wait
@auth_fail:
    lda #6
    sec
    rts
@ok:
    clc
    rts
@key_err:
    lda #11
    sec
    rts
@net_err:
    lda #9
    sec
    rts
@recv_err:
    jsr recv_fail
    sec
    rts

; ---------------------------------------------------------------------------
; channel_phase: CHANNEL_OPEN session, pty-req, shell
; ---------------------------------------------------------------------------
channel_phase:
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_OPEN
    jsr w_u8
    lda #<s_session
    sta srcp
    lda #>s_session
    sta srcp+1
    jsr w_cstr
    lda #0
    jsr w_u8
    jsr w_u8
    jsr w_u8
    jsr w_u8
    jsr w_u32_win64k         ; initial window 65536 = 00 01 00 00
    lda #4
    ldx #0
    jsr w_u32                ; max packet 1024
    jsr tx_finish
    bcc @open_sent
    jmp @net_err
@open_sent:
@wait_open:
    jsr recv_msg
    beq @open_recv
    jmp @recv_err
@open_recv:
    lda rx_msg
    cmp #SSH_MSG_CHANNEL_OPEN_CONFIRM
    beq @open_ok
    cmp #SSH_MSG_CHANNEL_OPEN_FAILURE
    bne @wait_open
    jmp @open_fail
@open_ok:
    jsr set_rp
    jsr r_u32                ; recipient (0)
    jsr r_u32                ; server channel
    lda #<srv_chan
    sta cz_p2
    lda #>srv_chan
    sta cz_p2+1
    jsr sav_le4
    jsr r_u32                ; remote window
    lda #<rem_win
    sta cz_p2
    lda #>rem_win
    sta cz_p2+1
    jsr sav_le4
    jsr r_u32                ; remote max packet
    lda #<rem_maxpkt
    sta cz_p2
    lda #>rem_maxpkt
    sta cz_p2+1
    jsr sav_le4
    ; local window = 65536: bytes 00 00 01 00 (LE)
    lda #0
    sta loc_win
    sta loc_win+1
    sta loc_win+3
    lda #1
    sta loc_win+2
    ; pty-req
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_REQUEST
    jsr w_u8
    lda #<srv_chan
    sta cz_p2
    lda #>srv_chan
    sta cz_p2+1
    jsr w_le4p
    lda #<s_pty
    sta srcp
    lda #>s_pty
    sta srcp+1
    jsr w_cstr
    lda #1
    jsr w_u8
    lda #<s_xterm
    sta srcp
    lda #>s_xterm
    sta srcp+1
    jsr w_cstr
    lda #0
    ldx t_cols
    jsr w_u32                ; columns
    lda #0
    ldx #24
    jsr w_u32                ; rows (row 0 is the client's command bar)
    lda #1
    ldx #$40
    jsr w_u32                ; 320 px
    lda #0
    ldx #200
    jsr w_u32                ; 200 px
    lda #0
    ldx #0
    jsr w_u32                ; empty terminal modes
    jsr tx_finish
    bcs @net_err
    jsr wait_chan_reply
    bcs @chan_fail
    ; shell
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_REQUEST
    jsr w_u8
    lda #<srv_chan
    sta cz_p2
    lda #>srv_chan
    sta cz_p2+1
    jsr w_le4p
    lda #<s_shell
    sta srcp
    lda #>s_shell
    sta srcp+1
    jsr w_cstr
    lda #1
    jsr w_u8
    jsr tx_finish
    bcs @net_err
    jsr wait_chan_reply
    bcs @chan_fail
    clc
    rts
@open_fail:
@chan_fail:
    lda #7
    sec
    rts
@net_err:
    lda #9
    sec
    rts
@recv_err:
    jsr recv_fail
    sec
    rts

wait_chan_reply:
@l:
    jsr recv_msg
    bne @err
    lda rx_msg
    cmp #SSH_MSG_CHANNEL_SUCCESS
    beq @ok
    cmp #SSH_MSG_CHANNEL_FAILURE
    beq @ok
    ; OpenSSH sends CHANNEL_WINDOW_ADJUST (and possibly CHANNEL_DATA)
    ; between the pty-req and shell replies; do not drop them.
    jsr session_msg
    lda sess_end
    bne @err
    jmp @l
@ok:
    clc
    rts
@err:
    sec
    rts

; ---------------------------------------------------------------------------
; session_loop: interactive terminal <-> channel loop
; ---------------------------------------------------------------------------
session_loop:
@loop:
    jsr render_dirty
    jsr kbd_scan
    lda kbd_disc
    bne @disc
    jsr sb_keys                ; C=+CRSR scrollback paging / drain keys in view
    lda sb_mode
    bne @nosend                ; no typed keys go to the shell while viewing
    jsr send_keys
    bcs @err_send
@nosend:
    jsr transport_recv
    cmp #RX_OK
    beq @pkt
    cmp #RX_NODATA
    beq @loop
    cmp #RX_EOF
    beq @eof
    cmp #RX_BADAUTH
    beq @badmac
    lda #9
    rts
@pkt:
    jsr session_msg
    lda sess_end
    beq @loop
    lda err_code
    rts
@disc:
    lda #0
    sta kbd_disc
    lda #0
    rts
@eof:
    lda #0
    rts
@badmac:
    lda #8
    rts
@err_send:
    lda #9
    rts

; send_keys: send queued keyboard bytes as CHANNEL_DATA (respects rem_win)
send_keys:
@again:
    lda kbd_qlen
    bne @have
    clc
    rts
@have:
    lda rem_win
    ora rem_win+1
    ora rem_win+2
    ora rem_win+3
    bne @win_ok
    clc
    rts
@win_ok:
    lda kbd_qlen
    cmp #32
    bcc @n_ok
    lda #32
@n_ok:
    ; clamp n to the remote window when the window fits in 24 bits
    ldx rem_win+2
    bne @n_set
    ldx rem_win+3
    bne @n_set
    cmp rem_win
    beq @n_set
    bcs @clamp
    bcc @n_set
@clamp:
    lda rem_win
    beq @again
@n_set:
    sta cz_a
    sta cz_b                 ; cz_b = n for window accounting
    ; build CHANNEL_DATA
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_DATA
    jsr w_u8
    lda #<srv_chan
    sta cz_p2
    lda #>srv_chan
    sta cz_p2+1
    jsr w_le4p
    lda #0
    ldx cz_a
    jsr w_u32                ; string length
@pop:
    lda cz_a
    beq @sent_build
    jsr kbd_get
    jsr w_u8
    dec cz_a
    jmp @pop
@sent_build:
    jsr tx_finish
    bcs @err
    ; rem_win -= n (cz_b)
    lda rem_win
    sec
    sbc cz_b
    sta rem_win
    lda rem_win+1
    sbc #0
    sta rem_win+1
    lda rem_win+2
    sbc #0
    sta rem_win+2
    lda rem_win+3
    sbc #0
    sta rem_win+3
    jmp @again
@err:
    sec
    rts

; ---------------------------------------------------------------------------
; session_msg: handle one received message
; ---------------------------------------------------------------------------
session_msg:
    jsr set_rp
    lda rx_msg
    cmp #SSH_MSG_CHANNEL_DATA
    beq @j_data
    cmp #SSH_MSG_CHANNEL_EXTENDED_DATA
    beq @j_ext
    cmp #SSH_MSG_CHANNEL_WINDOW_ADJUST
    beq @j_win
    cmp #SSH_MSG_CHANNEL_EOF
    beq @j_eof
    cmp #SSH_MSG_CHANNEL_CLOSE
    beq @j_close
    cmp #SSH_MSG_CHANNEL_REQUEST
    beq @j_req
    cmp #SSH_MSG_GLOBAL_REQUEST
    beq @j_glob
    cmp #SSH_MSG_DISCONNECT
    beq @j_disc
    cmp #SSH_MSG_KEXINIT
    beq @j_rekey
    cmp #SSH_MSG_CHANNEL_OPEN
    beq @j_open
    rts
@j_data:
    jmp m_data
@j_ext:
    jmp m_ext
@j_win:
    jmp m_win
@j_eof:
    rts
@j_close:
    jmp m_close
@j_req:
    jmp m_req
@j_glob:
    jmp m_glob
@j_disc:
    jmp m_disc
@j_rekey:
    jmp m_rekey
@j_open:
    jmp m_open

m_data:
    jsr r_u32
    jsr r_str
    jmp feed_data
m_ext:
    jsr r_u32
    jsr r_u32
    jsr r_str
feed_data:
    lda strp
    sta t_inp
    lda strp+1
    sta t_inp+1
    lda strl
    sta t_inlen
    lda strl+1
    sta t_inlen+1
    jsr sb_feed                ; term_feed_buf, keeping the view coherent
    ; local window accounting
    lda loc_win
    sec
    sbc strl
    sta loc_win
    lda loc_win+1
    sbc strl+1
    sta loc_win+1
    lda loc_win+2
    sbc #0
    sta loc_win+2
    lda loc_win+3
    sbc #0
    sta loc_win+3
    ; below 32768 -> WINDOW_ADJUST 32768
    lda loc_win+2
    ora loc_win+3
    bne @done
    lda loc_win+1
    and #$80
    bne @done
    jsr send_winadj
    lda loc_win+1
    clc
    adc #$80
    sta loc_win+1
    lda loc_win+2
    adc #0
    sta loc_win+2
    lda loc_win+3
    adc #0
    sta loc_win+3
@done:
    rts

send_winadj:
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_WINDOW_ADJUST
    jsr w_u8
    lda #<srv_chan
    sta cz_p2
    lda #>srv_chan
    sta cz_p2+1
    jsr w_le4p
    lda #$80
    ldx #0
    jsr w_u32                ; 32768
    jmp tx_finish

m_win:
    jsr r_u32                ; recipient channel
    jsr r_u32                ; window increment (big-endian in val32)
    lda rem_win
    clc
    adc val32+3
    sta rem_win
    lda rem_win+1
    adc val32+2
    sta rem_win+1
    lda rem_win+2
    adc val32+1
    sta rem_win+2
    lda rem_win+3
    adc val32+0
    sta rem_win+3
    rts

m_close:
    lda #1
    sta sess_end
    lda #0
    sta err_code
    rts

m_req:
    jsr r_u32
    jsr r_str
    jsr r_u8
    bcs @done
    beq @done
    ; want_reply -> CHANNEL_FAILURE
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_FAILURE
    jsr w_u8
    lda #<srv_chan
    sta cz_p2
    lda #>srv_chan
    sta cz_p2+1
    jsr w_le4p
    jsr tx_finish
@done:
    rts

m_glob:
    jsr r_str
    jsr r_u8
    bcs @done
    beq @done
    jsr tx_begin
    lda #SSH_MSG_REQUEST_FAILURE
    jsr w_u8
    jsr tx_finish
@done:
    rts

m_disc:
    lda #1
    sta sess_end
    lda #10
    sta err_code
    rts

m_rekey:
    jsr tx_begin
    lda #SSH_MSG_DISCONNECT
    jsr w_u8
    lda #0
    ldx #11
    jsr w_u32
    lda #<s_rekey
    sta srcp
    lda #>s_rekey
    sta srcp+1
    jsr w_cstr
    lda #0
    ldx #0
    jsr w_u32
    jsr tx_finish
    lda #1
    sta sess_end
    lda #10
    sta err_code
    rts

m_open:
    jsr r_str
    jsr r_u32
    jsr tx_begin
    lda #SSH_MSG_CHANNEL_OPEN_FAILURE
    jsr w_u8
    ldx #0
@w4:
    lda val32,x
    jsr w_u8
    inx
    cpx #4
    bne @w4
    lda #0
    ldx #1
    jsr w_u32                ; reason 1
    lda #0
    ldx #0
    jsr w_u32                ; description ""
    jsr w_u32                ; language ""
    jmp tx_finish

; ---------------------------------------------------------------------------
; strings (RODATA)
; ---------------------------------------------------------------------------
.segment "RODATA"
; The server address and port are editable at runtime (login form in
; login.s; read by run_connection and net_open): writable text buffers, the
; ssh_config.inc default followed by the slack the login form needs, so
; the host can grow to 15 characters and the port to 5 digits.  They live in
; RODATA because that is ordinary RAM at run time.  An over-long SSH_HOST or
; SSH_PORT_STR makes the .res count negative and fails the build.
srv_host:     .byte SSH_HOST, 0
              .res 16 - (* - srv_host)
srv_port:     .byte SSH_PORT_STR, 0
              .res 6 - (* - srv_port)

ssh_user_str: .byte SSH_USER, 0
ssh_key_d:    SSH_EMIT_KEY_D

.ifndef BUILD40
; 80-column build only: the landing screen is the display-profile chooser.
; (The 40-column build boots straight into the login form in login.s.)
s_menu:
    .byte $0D, $0A
    .byte "  C64SSH 0.4.13 - C64 Ultimate SSH", $0D, $0A
    .byte $0D, $0A
    .byte "  Select display profile:", $0D, $0A, $0D, $0A
    .byte "   2=80x25 green   3=80x25 amber", $0D, $0A
    .byte "   4=80x25 white", $0D, $0A
    .byte 0
s_menu_choice:
    .byte $0D, $0A, "  Choice: ", 0
.endif
s_hdr:
    .byte $0D, $0A, "Server: ", 0
s_connecting:
    .byte $0D, $0A, "Connecting...", $0D, $0A, 0
s_crypto:
    .byte "Preparing P-256 tables...", $0D, $0A, 0
s_cached:
    .byte "Using cached P-256 table.", $0D, $0A, 0
s_key:
    .byte "Computing key...", $0D, $0A, 0
s_open:
    .byte "Opening socket...", $0D, $0A, 0
s_kex:
    .byte "Key exchange...", $0D, $0A, 0
s_auth:
    .byte "Authenticating...", $0D, $0A, 0
s_tofu1:
    .byte $0D, $0A, "Host key:", $0D, $0A, "SHA256:", 0

s_res_hdr:
    .byte $0D, $0A, 0
s_press_key:
    .byte $0D, $0A, $0D, $0A, "Press any key to continue.", 0
s_rekey:
    .byte "Rekey not supported", 0
s_session:
    .byte "session", 0
s_userauth:
    .byte "ssh-userauth", 0
s_xterm:
    .byte "xterm", 0
s_pty:
    .byte "pty-req", 0
s_shell:
    .byte "shell", 0

r_messages:
    .word s_r0, s_r1, s_r2, s_r3, s_r4, s_r5
    .word s_r6, s_r7, s_r8, s_r9, s_r10, s_r11, s_r12
s_r0:  .byte "Disconnected.", $0D, $0A, 0
s_r1:
    .byte "UCI (Command Interface) not found.", $0D, $0A
    .byte "F2: enable it and the network, rerun.", $0D, $0A, 0
s_r2:  .byte "Could not open the TCP connection.", $0D, $0A
       .byte "Check Host/Port and network.", $0D, $0A, 0
s_r3:  .byte "Closed during handshake.", $0D, $0A, 0
s_r4:  .byte "KEX/host key failed.", $0D, $0A
       .byte "Needs curve25519-sha256, ecdsa-sha2-nistp256,", $0D, $0A
       .byte "chacha20-poly1305@openssh.com.", $0D, $0A, 0
s_r5:  .byte "Host key not trusted.", $0D, $0A, 0
s_r6:  .byte "Authentication failed.", $0D, $0A
       .byte "Check user/password.", $0D, $0A, 0
s_r7:  .byte "Could not open the channel.", $0D, $0A, 0
s_r8:  .byte "Packet MAC check failed.", $0D, $0A, 0
s_r9:  .byte "Protocol error / link lost.", $0D, $0A, 0
s_r10: .byte "Server disconnect or rekey.", $0D, $0A, 0
s_r11: .byte "Bad user key in config.", $0D, $0A, 0
s_r12:
    .byte "REU (RAM Expansion Unit) is disabled.", $0D, $0A
    .byte "F2 > Memory & ROMs > RAM Expansion Unit", $0D, $0A
    .byte "> Enabled (256 KB+); save with Y.", $0D, $0A, 0

b64tab:
    .byte "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
