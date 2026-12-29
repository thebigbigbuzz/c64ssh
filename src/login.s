; ===========================================================================
; login.s - connection settings screen (server IP + port, user, auth) and
;           username/password authentication
;
; The settings screen (boot menu choice 5) edits five fields on the C64:
;   Host      server IPv4 address (digits and '.', up to 15 characters)
;   Port      TCP port, 1..65535 (digits only, up to 5 characters)
;   User      SSH user name (up to 40 characters)
;   Auth      public key / password (SPACE toggles)
;   Password  masked, kept in RAM only
;
; Host and Port are the runtime server address used by net_open: srv_host is
; a NUL-terminated text buffer (c64ssh.s RODATA, writable in place, boot
; default SSH_HOST plus slack) and srv_port_num the parsed 16-bit port.  The
; port text (srv_port, boot default SSH_PORT_STR) is parsed by srv_validate.
; RETURN validates the fields (IPv4 dotted quad, port 1..65535) and saves; an
; error is printed under the help text and the form stays open until the next
; key.  The password is never written to the PRG, ssh_config.inc or the screen.
;
; Screen keys: UP/DOWN select field, SPACE toggles the method on the Auth
; field (and types a space in the text fields), DEL erases the last
; character, RETURN saves, RUN/STOP (lone ESC) returns to the menu.  Edits
; are live: there is no separate cancel buffer.
;
; The 64 KB image is full, so the routines are spread over the linker's free
; areas (see src/c64ssh.cfg); every routine is self-contained in one area and
; reached with jsr/jmp:
;   CLIENT_SPARE   login_init, lg_draw, lg_rows, lg_render, lg_value, lg_ret
;                  (tail of the VIC bitmap area, never fetched)
;   CLIENT_LOW     login_build_request (LOW tail, before TERM_CODE)
;   CLIENT_HIGHB   lg_put, lg_key, lg_del       (HIGH alignment hole 1)
;   CLIENT_HIGHC   login_print_menu, lg_esc     (HIGH alignment hole 2)
;   CLIENT_HIGH    lg_mask                      (HIGH tail; and c64ssh.s code)
;   CODE           srv_validate, sp_num, login_edit  (BANK)
;   RODATA         strings, field and string tables (BANK)
; ===========================================================================

.include "ssh_defs.inc"

.import t_pp, t_puts, term_putc, term_clear_home
.import render_dirty
.import kbd_scan, kbd_get, kbd_disc
.import auth_user, tx_buf, ssh_user_str, srv_host, srv_port
.importzp wp, srcp, tx_len, cz_p0, cz_a, cz_b, cz_c, cz_d, cz_e, cz_f, cz_g
.import w_u8, w_cstr
.import str_ssh_connection, str_password

.export login_init, login_print_menu, login_edit, login_build_request
.export lg_method, lg_field, lg_flags, lg_pass, srv_port_num

USER_MAX = 40
PASS_MAX = 32
HOST_MAX = 15
PORT_MAX = 5
NFIELDS  = 5

F_HOST   = 0
F_PORT   = 1
F_USER   = 2
F_AUTH   = 3
F_PASS   = 4

; string table indexes (lg_tab_lo/hi); the first two are the Auth values
; "public key" / "password" and match lg_method directly
LG_APK    = 0
LG_APW    = 1
LG_TITLE  = 2
LG_HELP   = 3
LG_NONE   = 4
LG_REVON  = 5
LG_REVOFF = 6
LG_MENU   = 7
LG_NL2    = 8
LG_HOST   = 9
LG_PORT   = 10
LG_USER   = 11
LG_AUTH   = 12
LG_PASS   = 13
LG_ERRH   = 14
LG_ERRP   = 15

.segment "BSS2"
lg_method:    .res 1      ; 0 = public key, 1 = password
lg_field:     .res 1      ; 0 host, 1 port, 2 user, 3 auth, 4 password
lg_flags:     .res 1      ; bit 0 dirty, bit 1 done
lg_tmp:       .res 1
lg_tmp2:      .res 1      ; scratch for lg_mask (lg_tmp holds the row index)
lg_nul:       .res 1      ; always 0: dummy buffer of the Auth field
lg_hi:        .res 1      ; field drawn in reverse video ($FF = none)
srv_port_num: .res 2      ; parsed port 1..65535, sent by net_open
lg_pass:      .res PASS_MAX+1

; ---------------------------------------------------------------------------
; login_init: boot hook - user name from SSH_USER into auth_user, then parse
; the default port text.  (srv_host / srv_port are RODATA buffers that already
; hold SSH_HOST / SSH_PORT_STR; lg_method and the password are zeroed with
; BSS2 = public key, empty password.)
; ---------------------------------------------------------------------------
.segment "CLIENT_SPARE"
login_init:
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
; login_print_menu: boot menu block (printed between s_menu and s_menu_choice)
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHC"
login_print_menu:
    ldx #LG_MENU
    jsr lg_put
    lda #$FF              ; boot-menu block: no highlighted field
    jmp lg_rows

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
; lg_render: draw the settings form into the terminal grid
; ---------------------------------------------------------------------------
lg_render:
    ldx #LG_TITLE
    jsr lg_put
    lda lg_field
    jsr lg_rows
    ldx #LG_HELP
    jmp lg_put

; ---------------------------------------------------------------------------
; lg_value: print field X's value at the cursor: its text, the auth method
; name, or the masked password
; ---------------------------------------------------------------------------
lg_value:
    lda sf_max,x
    beq @toggle
    bmi @masked
    lda sf_blo,x
    sta t_pp
    lda sf_bhi,x
    sta t_pp+1
    jmp t_puts
@toggle:
    lda lg_method
    clc
    adc #LG_APK
    tax
    jmp lg_put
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
; login_edit: modal settings screen; returns on RETURN or RUN/STOP
; ---------------------------------------------------------------------------
.segment "CODE"
login_edit:
    lda #0
    sta lg_field
    sta lg_flags
    jsr lg_draw
@loop:
    jsr kbd_scan
    lda kbd_disc
    bne @cancel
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
@cancel:
    lda #0
    sta kbd_disc
    rts

; ---------------------------------------------------------------------------
; lg_key: handle one keyboard byte in A
;   lg_field 0 host, 1 port, 2 user, 3 auth method, 4 password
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
    cmp #' '
    bne @k4
    ldx lg_field
    lda sf_max,x
    bne @spc              ; SPACE is text in the other fields
    lda lg_method         ; Auth: SPACE toggles public key <-> password
    eor #1
    sta lg_method
    rts
@spc:
    lda #' '
@k4:
    sta lg_tmp
    cmp #$20
    bcc @ret
    cmp #$7F
    bcs @ret
    ldx lg_field
    lda sf_max,x
    beq @ret              ; the Auth field takes no text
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
;   ESC [ A = cursor up, ESC [ B = cursor down, lone ESC / C=+RUN/STOP = save
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHC"
lg_esc:
    jsr kbd_get
    bcc @done2            ; lone ESC = RUN/STOP: back to the menu, edits kept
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
    lda #2
    sta lg_flags
    rts

; ---------------------------------------------------------------------------
; strings, string table and field table
; ---------------------------------------------------------------------------
.segment "RODATA"

lg_tab_lo:
    .byte <s_lg_pk, <s_lg_pw, <s_lg_title, <s_lg_help, <s_lg_none
    .byte <s_revon, <s_revoff, <s_lg_menu, <s_lg_nl2
    .byte <s_lbl_host, <s_lbl_port, <s_lbl_user, <s_lbl_auth, <s_lbl_pass
    .byte <s_lg_errh, <s_lg_errp
lg_tab_hi:
    .byte >s_lg_pk, >s_lg_pw, >s_lg_title, >s_lg_help, >s_lg_none
    .byte >s_revon, >s_revoff, >s_lg_menu, >s_lg_nl2
    .byte >s_lbl_host, >s_lbl_port, >s_lbl_user, >s_lbl_auth, >s_lbl_pass
    .byte >s_lg_errh, >s_lg_errp

; per-field tables indexed by lg_field: buffer pointers and field kind/max:
;   sf_max = 0        Auth method (no text, SPACE toggles; its buffer is the
;                     always-zero lg_nul byte so DEL finds an empty string)
;   sf_max = $80|max  masked text (password; max characters = max)
;   sf_max = max      plain text, at most max characters
sf_blo:     .byte <srv_host, <srv_port, <auth_user, <lg_nul, <lg_pass
sf_bhi:     .byte >srv_host, >srv_port, >auth_user, >lg_nul, >lg_pass
sf_max:     .byte HOST_MAX, PORT_MAX, USER_MAX, 0, PASS_MAX+$80

s_lg_pk:    .byte "public key", 0
s_lg_pw     = str_password
s_lg_title: .byte $0D, $0A, "  Settings", 0
s_lg_help:  .byte $0D, $0A, $0D, $0A
            .byte " UP/DN field  SPACE auth", $0D, $0A
            .byte " DEL erase  RETURN save", $0D, $0A
            .byte " RUN/STOP back", 0
s_lg_none:  .byte "(none)", 0
s_revon:    .byte $1B, "[7m", 0
s_revoff:   .byte $1B, "[0m", 0
s_lg_menu:  .byte $0D, $0A, "  5 = Connection settings", 0
s_lg_nl2:   .byte $0D, $0A, "  ", 0
s_lbl_host: .byte "Host:     ", 0
s_lbl_port: .byte "Port:     ", 0
s_lbl_user: .byte "User:     ", 0
s_lbl_auth: .byte "Auth:     ", 0
s_lbl_pass: .byte "Password: ", 0
s_lg_errh:  .byte $0D, $0A, "  ! Bad IP", 0
s_lg_errp:  .byte $0D, $0A, "  ! Port 1-65535", 0
