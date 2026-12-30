; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; login.s - login form (server IP + port, user, password) and
;           username/password authentication
;
; The login form is the 40-column build's boot screen and follows the
; display-profile chooser in the 80-column build.  It edits four fields:
;   Host      server IPv4 address (digits and '.', up to 15 characters)
;   Port      TCP port, 1..65535 (digits only, up to 5 characters)
;   User      SSH user name (up to 40 characters)
;   Password  masked, kept in RAM only
;
; Authentication is password-only: lg_method is forced to 1 (password) in
; login_init and the public-key path in c64ssh.s (ssh_pubkey.s) is kept in
; the tree but not reachable from the UI (hidden for now).
;
; Host and Port are the runtime server address used by net_open: srv_host is
; a NUL-terminated text buffer (c64ssh.s RODATA, writable in place, boot
; default SSH_HOST plus slack) and srv_port_num the parsed 16-bit port.  The
; port text (srv_port, boot default SSH_PORT_STR) is parsed by srv_validate.
; RETURN validates the fields (IPv4 dotted quad, port 1..65535) and connects;
; an error is printed under the help text and the form stays open until the
; next key.  The password is never written to the PRG, ssh_config.inc or the
; screen.
;
; Screen keys: UP/DOWN select field, DEL erases the last character, RETURN
; validates and connects (lone ESC / RUN/STOP does the same).  Edits are
; live: there is no separate cancel buffer, and the fields are kept when the
; form is shown again after a session ends.
;
; The 64 KB image is full, so the routines are spread over the linker's free
; areas (see src/c64ssh.cfg); every routine is self-contained in one area and
; reached with jsr/jmp:
;   CLIENT_SPARE   login_init, lg_draw, lg_rows, lg_render, lg_value, lg_ret
;                  (tail of the VIC bitmap area, never fetched)
;   CLIENT_LOW     login_build_request (LOW tail, before TERM_CODE)
;   CLIENT_HIGHB   lg_put, lg_key, lg_del       (HIGH alignment hole 1)
;   CLIENT_HIGHC   lg_esc                       (HIGH alignment hole 2)
;   CLIENT_HIGH    lg_mask                      (HIGH tail; and c64ssh.s code)
;   CODE           srv_validate, sp_num, login_edit  (BANK)
;   RODATA         strings, field and string tables (BANK)
; ===========================================================================

.include "ssh_defs.inc"

.import t_pp, t_puts, term_putc, term_clear_home
.import render_dirty, print_turbo_hint
.import kbd_scan, kbd_get, kbd_disc
.import auth_user, tx_buf, ssh_user_str, srv_host, srv_port
.importzp wp, srcp, tx_len, cz_p0, cz_a, cz_b, cz_c, cz_d, cz_e, cz_f, cz_g
.import w_u8, w_cstr
.import str_ssh_connection, str_password

.export login_init, login_edit, login_build_request
.export lg_method, lg_field, lg_flags, lg_pass, srv_port_num

USER_MAX = 40
PASS_MAX = 32
HOST_MAX = 15
PORT_MAX = 5
NFIELDS  = 4

F_HOST   = 0
F_PORT   = 1
F_USER   = 2
F_PASS   = 3

; string table indexes (lg_tab_lo/hi); the labels are consecutive
; (LG_HOST..LG_PASS) so lg_rows can index them with LG_HOST + field
LG_TITLE  = 0
LG_HELP   = 1
LG_NONE   = 2
LG_REVON  = 3
LG_REVOFF = 4
LG_NL2    = 5
LG_HOST   = 6
LG_PORT   = 7
LG_USER   = 8
LG_PASS   = 9
LG_ERRH   = 10
LG_ERRP   = 11

.segment "BSS2"
lg_method:    .res 1      ; 0 = public key, 1 = password (forced to 1)
lg_field:     .res 1      ; 0 host, 1 port, 2 user, 3 password
lg_flags:     .res 1      ; bit 0 dirty, bit 1 done
lg_tmp:       .res 1
lg_tmp2:      .res 1      ; scratch for lg_mask (lg_tmp holds the row index)
lg_hi:        .res 1      ; field drawn in reverse video ($FF = none)
srv_port_num: .res 2      ; parsed port 1..65535, sent by net_open
lg_pass:      .res PASS_MAX+1

; ---------------------------------------------------------------------------
; login_init: boot hook - user name from SSH_USER into auth_user, force
; password authentication (public-key UI hidden) and parse the default port
; text.  (srv_host / srv_port are RODATA buffers that already hold
; SSH_HOST / SSH_PORT_STR; the password is zeroed with BSS2.)
; ---------------------------------------------------------------------------
.segment "CLIENT_SPARE"
login_init:
    lda #1                ; lg_method: password only
    sta lg_method
    ldx #0
@u:
    lda ssh_user_str,x
    sta auth_user,x
    beq @ud
    inx
    cpx #USER_MAX
    bcc @u
@ud:
    lda #0
    sta auth_user,x
    jmp srv_validate       ; sets srv_port_num from the port text

; ---------------------------------------------------------------------------
; lg_put: print string table entry X (NUL-terminated) via t_puts
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHB"
lg_put:
    lda lg_tab_lo,x
    sta t_pp
    lda lg_tab_hi,x
    sta t_pp+1
    jmp t_puts

; ---------------------------------------------------------------------------
; lg_draw: clear the screen and repaint the settings form
; ---------------------------------------------------------------------------
.segment "CLIENT_SPARE"
lg_draw:
    jsr term_clear_home
    jsr lg_render
    jmp render_dirty

; ---------------------------------------------------------------------------
; lg_rows: print the NFIELDS field rows (prefix + label + value); A = the
; field to draw in reverse video ($FF = none, the boot-menu block)
; ---------------------------------------------------------------------------
lg_rows:
    sta lg_hi
    ldx #0
@l:
    stx lg_tmp
    ldx #LG_NL2
    jsr lg_put
    ldx lg_tmp
    txa
    clc
    adc #LG_HOST          ; labels are consecutive: LG_HOST..LG_PASS
    tax
    jsr lg_put
    ldx lg_tmp
    cpx lg_hi
    bne @nohi
    ldx #LG_REVON
    jsr lg_put
    ldx lg_tmp
    jsr lg_value
    ldx #LG_REVOFF
    jsr lg_put
    jmp @nx
@nohi:
    ldx lg_tmp
    jsr lg_value
@nx:
    ldx lg_tmp
    inx
    cpx #NFIELDS
    bne @l
    rts

; ---------------------------------------------------------------------------
; lg_render: draw the login form into the terminal grid, followed by the
; turbo hint when $D031 is not writable
; ---------------------------------------------------------------------------
lg_render:
    ldx #LG_TITLE
    jsr lg_put
    ldx #LG_HELP          ; key commands at the top, under the title
    jsr lg_put
    lda lg_field
    jsr lg_rows
    jmp print_turbo_hint

; ---------------------------------------------------------------------------
; lg_value: print field X's value at the cursor: its text, or the masked
; password (sf_max bit 7 set)
; ---------------------------------------------------------------------------
lg_value:
    lda sf_max,x
    bmi @masked
    lda sf_blo,x
    sta t_pp
    lda sf_bhi,x
    sta t_pp+1
    jmp t_puts
@masked:
    jmp lg_mask

; ---------------------------------------------------------------------------
; login_build_request: password SSH_MSG_USERAUTH_REQUEST into tx_buf/tx_len
;   RFC 4252 section 8: boolean FALSE (FALSE = no password change request)
;   in : auth_user (NUL-terminated), lg_pass (NUL-terminated)
; ---------------------------------------------------------------------------
.segment "CLIENT_LOW"
login_build_request:
    lda #<tx_buf
    sta wp
    lda #>tx_buf
    sta wp+1
    lda #SSH_MSG_USERAUTH_REQUEST
    jsr w_u8
    lda #<auth_user
    sta srcp
    lda #>auth_user
    sta srcp+1
    jsr w_cstr
    lda #<str_ssh_connection
    sta srcp
    lda #>str_ssh_connection
    sta srcp+1
    jsr w_cstr
    lda #<str_password
    sta srcp
    lda #>str_password
    sta srcp+1
    jsr w_cstr
    lda #0
    jsr w_u8
    lda #<lg_pass
    sta srcp
    lda #>lg_pass
    sta srcp+1
    jsr w_cstr
    lda wp
    sec
    sbc #<tx_buf
    sta tx_len
    lda wp+1
    sbc #>tx_buf
    sta tx_len+1
    rts

; ---------------------------------------------------------------------------
; lg_mask: print one asterisk per password character, or "(none)" when the
; password is empty
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGH"
lg_mask:
    ldx #0
@l:
    lda lg_pass,x
    beq @end
    stx lg_tmp2
    lda #'*'
    jsr term_putc
    ldx lg_tmp2
    inx
    bne @l
@end:
    cpx #0
    bne @done
    ldx #LG_NONE
    jmp lg_put
@done:
    rts

.segment "CODE"
; ---------------------------------------------------------------------------
; srv_validate: check the Host and Port fields and parse the port.
;   out: A = 0 ok (srv_port_num = 1..65535), 1 bad host, 2 bad port
; ---------------------------------------------------------------------------
srv_validate:
    lda #<srv_host
    sta cz_p0
    lda #>srv_host
    sta cz_p0+1
    lda #0
    sta cz_g               ; octets accepted
@oct:
    jsr sp_num             ; cz_c/cz_d = value, C=1 on no digit / overflow
    bcs @bad
    lda cz_d
    bne @bad               ; octet > 255
    inc cz_g
    ldy #0
    lda (cz_p0),y
    beq @hend
    cmp #'.'
    bne @bad               ; octets are dot separated
    lda cz_g
    cmp #4
    bcs @bad               ; more than four octets
    inc cz_p0
    bne @oct
    inc cz_p0+1
    bne @oct
@hend:
    lda cz_g
    cmp #4
    bne @bad               ; fewer than four octets
    lda #<srv_port
    sta cz_p0
    lda #>srv_port
    sta cz_p0+1
    jsr sp_num
    bcs @badp
    ldy #0
    lda (cz_p0),y
    bne @badp              ; text after the port digits
    lda cz_c
    ora cz_d
    beq @badp              ; port 0
    lda cz_c
    sta srv_port_num
    lda cz_d
    sta srv_port_num+1
    lda #0
    rts
@badp:
    lda #2
    rts
@bad:
    lda #1
    rts

; sp_num: parse a decimal number at (cz_p0) into cz_c (lo) / cz_d (hi) and
; advance cz_p0 past its digits.  Out: C=0 ok, C=1 when there is no digit or
; the value does not fit in 16 bits.  Used for the IPv4 octets and the port.
sp_num:
    lda #0
    sta cz_b               ; digit count
    sta cz_c
    sta cz_d
@l:
    ldy #0
    lda (cz_p0),y
    sec
    sbc #'0'
    bcc @end
    cmp #10
    bcs @end
    sta cz_a               ; digit
    inc cz_b
    lda cz_c
    sta cz_e
    lda cz_d
    sta cz_f
    ldx #9                 ; value = value + value*9 = value*10
@m:
    clc
    lda cz_c
    adc cz_e
    sta cz_c
    lda cz_d
    adc cz_f
    sta cz_d
    bcs @bad               ; > 65535
    dex
    bne @m
    lda cz_c
    clc
    adc cz_a
    sta cz_c
    lda cz_d
    adc #0
    bcs @bad
    sta cz_d               ; + digit
    inc cz_p0
    bne @l
    inc cz_p0+1
    jmp @l
@end:
    lda cz_b
    beq @bad               ; empty
    clc
    rts
@bad:
    sec
    rts

; ---------------------------------------------------------------------------
; login_edit: modal login form (boot screen in the 40-column build, after
; the profile chooser in the 80-column build); returns on RETURN / ESC once
; the Host and Port fields validate.  Host is the active field on entry.
; ---------------------------------------------------------------------------
.segment "CODE"
login_edit:
    lda #0
    sta lg_field          ; start with entering the host
    sta lg_flags
    jsr lg_draw
@loop:
    jsr kbd_scan
    lda kbd_disc
    beq @get
    lda #0                ; C= + RUN/STOP: ignore, stay in the form
    sta kbd_disc
    jmp @loop
@get:
    jsr kbd_get
    bcc @idle
    pha                   ; keep the key byte: lg_key takes it in A
    lda #1                ; any key repaints the form
    sta lg_flags
    pla
    jsr lg_key
    lda lg_flags
    and #2                ; lg_ret saved the form
    beq @loop             ; else 1 = repaint, 0 = keep a printed error
    rts
@idle:
    lda lg_flags
    beq @loop
    lda #0
    sta lg_flags
    jsr lg_draw
    jmp @loop

; ---------------------------------------------------------------------------
; lg_key: handle one keyboard byte in A
;   lg_field 0 host, 1 port, 2 user, 3 password
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHB"
lg_key:
    cmp #$0D
    bne @k1
    jmp lg_ret
@k1:
    cmp #$1B
    bne @k2
    jmp lg_esc
@k2:
    cmp #$7F
    bne @k3
    jmp lg_del
@k3:
    sta lg_tmp
    cmp #$20
    bcc @ret
    cmp #$7F
    bcs @ret
    ldx lg_field
    cpx #F_PORT
    bne @app
    lda lg_tmp
    cmp #'0'
    bcc @ret
    cmp #'9'+1
    bcs @ret              ; Port: digits only
@app:
    lda sf_blo,x
    sta cz_p0
    lda sf_bhi,x
    sta cz_p0+1
    lda sf_max,x
    and #$7F
    sta cz_e
    ldy #0
@f:
    lda (cz_p0),y
    beq @put
    iny
    cpy cz_e
    bcc @f
@ret:
    rts
@put:
    lda lg_tmp
    sta (cz_p0),y
    iny
    lda #0
    sta (cz_p0),y
    rts

; lg_del: remove the last character of the active field
lg_del:
    ldx lg_field
    lda sf_blo,x
    sta cz_p0
    lda sf_bhi,x
    sta cz_p0+1
    ldy #0
@l:
    lda (cz_p0),y
    beq @end
    iny
    bne @l
@end:
    dey
    bmi @ret
    lda #0
    sta (cz_p0),y
@ret:
    rts

; ---------------------------------------------------------------------------
; lg_ret: RETURN - validate the form; close when OK, else show the error and
; stay in the form (the next key repaints it)
; ---------------------------------------------------------------------------
.segment "CLIENT_SPARE"
lg_ret:
    jsr srv_validate
    beq @ok
    tax                   ; srv_validate: A/X = 1 bad host, 2 bad port
    lda #0                ; keep the form open with the error on screen
    sta lg_flags
    txa
    clc
    adc #LG_ERRH-1        ; 1 -> LG_ERRH (host), 2 -> LG_ERRP (port)
    tax
    jmp lg_put
@ok:
    lda #2
    sta lg_flags
    rts

; ---------------------------------------------------------------------------
; lg_key escape handler (self-contained; entered with jmp from lg_key):
;   ESC [ A = cursor up, ESC [ B = cursor down, lone ESC = validate/connect
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHC"
lg_esc:
    jsr kbd_get
    bcc @done2            ; lone ESC = RUN/STOP: validate/connect (like RETURN)
    cmp #'['
    bne @drain
    jsr kbd_get
    bcc @xret
    cmp #'B'
    beq @down
    cmp #'A'
    bne @drain
    lda lg_field
    bne @mu
    lda #NFIELDS
@mu:
    sec
    sbc #1
    jmp @setf
@down:
    lda lg_field
    clc
    adc #1
    cmp #NFIELDS
    bcc @setf
    lda #0
@setf:
    sta lg_field
@xret:
    rts
@drain:
    jsr kbd_get
    bcs @drain
    rts
@done2:
    jmp lg_ret            ; lone ESC: validate and connect when OK

; ---------------------------------------------------------------------------
; strings, string table and field table
; ---------------------------------------------------------------------------
.segment "RODATA"

lg_tab_lo:
    .byte <s_lg_title, <s_lg_help, <s_lg_none
    .byte <s_revon, <s_revoff, <s_lg_nl2
    .byte <s_lbl_host, <s_lbl_port, <s_lbl_user, <s_lbl_pass
    .byte <s_lg_errh, <s_lg_errp
lg_tab_hi:
    .byte >s_lg_title, >s_lg_help, >s_lg_none
    .byte >s_revon, >s_revoff, >s_lg_nl2
    .byte >s_lbl_host, >s_lbl_port, >s_lbl_user, >s_lbl_pass
    .byte >s_lg_errh, >s_lg_errp

; per-field tables indexed by lg_field: buffer pointers and field kind/max:
;   sf_max = $80|max  masked text (password; max characters = max)
;   sf_max = max      plain text, at most max characters
sf_blo:     .byte <srv_host, <srv_port, <auth_user, <lg_pass
sf_bhi:     .byte >srv_host, >srv_port, >auth_user, >lg_pass
sf_max:     .byte HOST_MAX, PORT_MAX, USER_MAX, PASS_MAX+$80

s_lg_title: .byte $0D, $0A, "  C64SSH 0.4.12 - C64 Ultimate SSH", 0
s_lg_help:  .byte $0D, $0A, $0D, $0A
            .byte " UP/DN field  DEL erase", $0D, $0A
            .byte " RETURN connect", $0D, $0A, 0
s_lg_none:  .byte "(none)", 0
s_revon:    .byte $1B, "[7m", 0
s_revoff:   .byte $1B, "[0m", 0
s_lg_nl2:   .byte $0D, $0A, "  ", 0
s_lbl_host: .byte "Host:     ", 0
s_lbl_port: .byte "Port:     ", 0
s_lbl_user: .byte "User:     ", 0
s_lbl_pass: .byte "Password: ", 0
s_lg_errh:  .byte $0D, $0A, "  ! Bad IP", 0
s_lg_errp:  .byte $0D, $0A, "  ! Port 1-65535", 0
