; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; client_buffers.s - runtime buffers and mutable state
;
; Two RAM areas (both zeroed by the boot stub):
;   BSS  $E000-$FFF9  large arrays: terminal grid, packet buffers, and the
;                     crypto union (client_data.s, segment BSS_UNION)
;   BSS2 $0200-$03FF  small state variables (BASIC input buffer, free once
;                     BASIC/KERNAL are banked out)
;
; The client is built as two variants (-D BUILD40 / -D BUILD80, see
; Makefile and src/render.s): a 40x25 full-colour build and an 80x25
; monochrome build.  Each allocates only the terminal grid its renderer uses.
;
; Terminal grid:
;   BUILD40: term_chars 1000, term_attr 1000 and term_color 1000 (separate
;            arrays: 40x25 cells, colour byte (fg<<4)|bg per cell).
;   BUILD80: term_chars 2000, term_attr 2000 (style bits 1 reverse, 2 bold,
;            4 underline); term_color is an unused alias into the upper half.
; ===========================================================================

.segment "BSS"

.export bss_start, bss_end
bss_start:

; --- terminal grid -----------------------------------------------------------
.export term_chars, term_attr, term_color
.ifdef BUILD40
term_chars:     .res 1000      ; glyph index per cell (40x25)
term_attr:      .res 1000      ; style bits: 1 reverse, 2 bold, 4 underline
term_color:     .res 1000      ; colour byte per cell: (fg<<4)|bg
.else
term_chars:     .res 2000      ; glyph index per cell (80x25)
term_attr:      .res 2000      ; style bits: 1 reverse, 2 bold, 4 underline
term_color      = term_attr + 1000      ; unused in the 80-column build
.endif

; --- packet / network buffers ------------------------------------------------
; rx_pkt is sized for a stock OpenSSH 10.x server KEXINIT (about 1.3 KB):
; the exchange hash absorbs the server KEXINIT straight from this buffer
; (src/ssh_kex.s), so no separate I_S buffer exists.
;
; rx_pkt must be the LAST item in the BSS segment: BSS_UNION (the crypto
; union, client_data.s) follows it in memory.  Before authentication the
; receive window is RX_MAX_PLEN (1452) so rx_pkt stays inside its 1472
; bytes.  Once authentication has succeeded the union (KEX/auth scratch) is
; dead, and transport_recv lets rx_pkt grow physically into it up to
; RX_MAX_PLEN_BIG (3040), which fits a post-auth hostkeys-00@openssh.com
; GLOBAL_REQUEST from OpenSSH 10.6 (~2 KB: rsa + ecdsa + ed25519 + ML-DSA).
; The linker assert in client_data.s pins rx_pkt+1472 == union_base.
.export rx_pkt, tx_pkt, resp_buf
tx_pkt:         .res 384
resp_buf:       .res 264      ; 2-byte UCI count + UCI_READ_CHUNK (256) + slack
rx_pkt:         .res 1472

bss_end:

.segment "BSS2"

; --- terminal state ----------------------------------------------------------
.export t_cols, t_row, t_col, t_fg, t_bg, t_attr, t_charset
.export t_vt_state, t_vt_np, t_vt_p0, t_vt_p1, t_vt_p2, t_vt_p3
.export t_vt_p4, t_vt_p5, t_vt_p6, t_vt_p7
.export t_vt_priv, t_wrap, t_save_row, t_save_col, t_dirty
.export t_profile, t_theme
.export t_bar
t_cols:         .res 1
t_row:          .res 1
t_col:          .res 1
t_fg:           .res 1
t_bg:           .res 1
t_attr:         .res 1
t_charset:      .res 1
t_vt_state:     .res 1
t_vt_np:        .res 1
t_vt_p0:        .res 1
t_vt_p1:        .res 1
t_vt_p2:        .res 1
t_vt_p3:        .res 1
t_vt_p4:        .res 1
t_vt_p5:        .res 1
t_vt_p6:        .res 1
t_vt_p7:        .res 1
t_vt_priv:      .res 1
t_wrap:         .res 1
t_save_row:     .res 1
t_save_col:     .res 1
t_dirty:        .res 4
t_profile:      .res 1         ; 0=40 colour, 1=80 green, 2=80 amber, 3=80 white
t_theme:        .res 1
t_bar:          .res 1         ; 1 = grid row 0 reserved for the session command bar

; --- keyboard state ----------------------------------------------------------
.export kbd_cur, kbd_prev, kbd_repeat_idx, kbd_repeat_ticks, kbd_hold_idx
.export kbd_last_tod, kbd_ctrl, kbd_shift, kbd_q, kbd_qlen
kbd_cur:        .res 8
kbd_prev:       .res 8
kbd_repeat_idx: .res 1
kbd_repeat_ticks: .res 1
kbd_hold_idx:   .res 1
kbd_last_tod:   .res 1
kbd_ctrl:       .res 1
kbd_shift:      .res 1
kbd_q:          .res 32        ; pending terminal bytes
kbd_qlen:       .res 1

; --- UCI / network state -----------------------------------------------------
.export sock_handle, net_pos, net_len, uci_status_buf, uci_status_len
.export uci_resp_count, uci_tmpa, uci_tmpb, uci_tmpc, uci_tmp16, uci_tmp16b
.export uci_tol_last, uci_tol_elapsed, net_wptr, net_wlen, net_rtmp
.export resp_ptr, resp_max
sock_handle:    .res 1
net_pos:        .res 2
net_len:        .res 2
uci_status_buf: .res 64
uci_status_len: .res 1
uci_resp_count: .res 2
uci_tmpa:       .res 1
uci_tmpb:       .res 1
uci_tmpc:       .res 1
uci_tmp16:      .res 2
uci_tmp16b:     .res 2
uci_tol_last:   .res 1
uci_tol_elapsed:.res 1
net_wptr:       .res 2
net_wlen:       .res 2
net_rtmp:       .res 2
resp_ptr:       .res 2
resp_max:       .res 2

; --- amber palette state (80-column build only: main/amber.o) ---------------
.ifndef BUILD40
.export pal_ok, amber_on, pal_saved, pal_buf, pal_idx, pal_r, pal_g, pal_b
.export pal_count
pal_ok:         .res 1
amber_on:       .res 1
pal_saved:      .res 3
pal_buf:        .res 48
pal_idx:        .res 1
pal_r:          .res 1
pal_g:          .res 1
pal_b:          .res 1
pal_count:      .res 1
.endif

; --- transport state ---------------------------------------------------------
.export tx_seq, rx_seq, tx_enc, rx_enc, rx_have, rx_need, rx_msg
.export rx_payoff, rx_paylen, rx_total, tr_err, tx_limit
tx_seq:         .res 4
rx_seq:         .res 4
tx_enc:         .res 1
rx_enc:         .res 1
rx_have:        .res 2
rx_need:        .res 2
rx_msg:         .res 1
rx_payoff:      .res 2
rx_paylen:      .res 2
rx_total:       .res 2
tr_err:         .res 1
tx_limit:       .res 1

; --- handshake receive idle timer (ssh_net.s rx_idle_*) ---------------------
.export net_to_last, net_to_cnt
net_to_last:    .res 1         ; CIA1 TOD tenths of the last observed read
net_to_cnt:     .res 2         ; tenths waited without received data

; --- connection / session state ----------------------------------------------
.export srv_chan, rem_win, rem_maxpkt, loc_win, chan_open
.export auth_done, sess_end, err_code, out_p, conn_flags
srv_chan:       .res 4
rem_win:        .res 4
rem_maxpkt:     .res 4
loc_win:        .res 4
chan_open:      .res 1
auth_done:      .res 1
sess_end:       .res 1
err_code:       .res 1
out_p:          .res 2
conn_flags:     .res 1

; --- miscellaneous scratch ---------------------------------------------------
.export rng_seed
.export rng_dst, rng_len, rng_ctr
rng_dst:        .res 2
rng_len:        .res 2
rng_ctr:        .res 1
rng_seed:       .res 32

; --- authentication identity (login.s; live-edited in the settings screen) ---
.export auth_user, auth_priv
auth_user:      .res 64       ; user name (NUL-terminated, edited at runtime)
auth_priv:      .res 32       ; user private key (copied from ssh_key_d)

; --- precomputed ephemeral X25519 public key Q_C ------------------------------
; Computed by ssh_kex_ecdh_prepare BEFORE the TCP socket is opened (the base
; point multiply takes ~7 s at 64 MHz; doing it before connecting keeps it out
; of the server's LoginGraceTime window).  Lives outside BSS_UNION so the
; version exchange (vs_buf) cannot clobber it.
.export qc_pre
qc_pre:         .res 32

; --- known-host table cursor (hostkeys.s) ------------------------------------
; Slot index (0..KH_SLOTS-1) of the REU bank-3 record being checked/stored.
.export kh_slot
kh_slot:        .res 1
