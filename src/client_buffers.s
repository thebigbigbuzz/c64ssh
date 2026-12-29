; ===========================================================================
; client_buffers.s - runtime buffers and mutable state
;
; Two RAM areas (both zeroed by the boot stub):
;   BSS  $E000-$FFF9  large arrays: terminal grid, packet buffers, and the
;                     crypto union (client_data.s, segment BSS_UNION)
;   BSS2 $0200-$03FF  small state variables (BASIC input buffer, free once
;                     BASIC/KERNAL are banked out)
;
; Terminal grid:
;   term_chars 2000  glyph per cell
;   term_attr  2000  style bits (1 reverse, 2 bold, 4 underline)
;   term_color       = term_attr + 1000: 40-column colour byte per cell
;                    ((fg<<4)|bg, cells 0..999).  In 40-column mode cells
;                    1000..1999 do not exist, so the colour bytes live in the
;                    upper half of term_attr; in 80-column mode the renderer
;                    never reads term_color and the terminal never writes it.
; ===========================================================================

.segment "BSS"

.export bss_start, bss_end
bss_start:

; --- terminal grid -----------------------------------------------------------
.export term_chars, term_attr, term_color
term_chars:     .res 2000      ; glyph index per cell
term_attr:      .res 2000      ; style bits: 1 reverse, 2 bold, 4 underline
term_color      = term_attr + 1000

; --- packet / network buffers ------------------------------------------------
.export rx_pkt, tx_pkt, resp_buf
rx_pkt:         .res 1216
tx_pkt:         .res 384
resp_buf:       .res 520

bss_end:

.segment "BSS2"

; --- terminal state ----------------------------------------------------------
.export t_cols, t_row, t_col, t_fg, t_bg, t_attr, t_charset
.export t_vt_state, t_vt_np, t_vt_p0, t_vt_p1, t_vt_p2, t_vt_p3
.export t_vt_priv, t_wrap, t_save_row, t_save_col, t_dirty
.export t_profile, t_theme
.export t_render_top, t_render_bot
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
t_vt_priv:      .res 1
t_wrap:         .res 1
t_save_row:     .res 1
t_save_col:     .res 1
t_dirty:        .res 4
t_profile:      .res 1         ; 0=40 colour, 1=80 green, 2=80 amber, 3=80 white
t_theme:        .res 1
t_render_top:   .res 1         ; first dirty row
t_render_bot:   .res 1         ; last dirty row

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

; --- amber palette state -----------------------------------------------------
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

; --- authentication identity (login.s; live-edited in the login screen) ------
.export auth_user, auth_priv
auth_user:      .res 64       ; user name (NUL-terminated, edited at runtime)
auth_priv:      .res 32       ; user private key (copied from ssh_key_d)
