; ===========================================================================
; login.s - login settings screen + username/password authentication
;
; Two additions to the client:
;   * a runtime login settings screen (boot menu choice 5): user name, auth
;     method (public key / password) and password, entered on the C64;
;   * SSH "password" authentication (RFC 4252 section 8) as an alternative to
;     the public-key method.
;
; All state lives in BSS2 (zeroed at boot: default method = public key, empty
; password).  The password is kept in RAM only; it is never written to the
; PRG, ssh_config.inc or the screen.  The user name starts as SSH_USER from
; ssh_config.inc (login_init copies it) and is edited in place afterwards.
;
; Screen keys: UP/DOWN select field, SPACE toggles the method on the Auth
; field (and types a space in the text fields), DEL erases the last
; character, RETURN saves, RUN/STOP (lone ESC) returns to the menu.  Edits
; are live: there is no separate cancel buffer.
;
; The 64 KB address space is full, so the routines are spread over the
; linker's free areas (see src/c64ssh.cfg); every routine is self-contained
; in one area and reached with jsr/jmp:
;   CLIENT_LOW     login_init                   (LOW tail, before TERM_CODE)
;   CLIENT_SPARE   lg_draw, lg_render, login_build_request (bitmap tail)
;   CLIENT_HIGHB   lg_put, lg_key body           (HIGH alignment hole 1)
;   CLIENT_HIGHC   login_print_menu, lg_esc      (HIGH alignment hole 2)
;   CLIENT_HIGH    lg_mask                      (HIGH tail)
;   CODE           login_edit, lg_wstr           (BANK tail)
;   RODATA         strings and tables           (BANK)
; ===========================================================================

.include "ssh_defs.inc"

.import t_pp, t_puts, term_putc, term_clear_home
.import render_dirty
.import kbd_scan, kbd_get, kbd_disc
.import auth_user, tx_buf, ssh_user_str
.importzp wp, srcp, tx_len, cz_p0
.import w_u8, w_cstr
.import str_ssh_connection, str_password

.export login_init, login_print_menu, login_edit, login_build_request
.export lg_method, lg_field, lg_flags, lg_lens, lg_pass

USER_MAX = 40
PASS_MAX = 32

; string table indexes (lg_tab_lo/hi); the first two are the boot-menu
; auth lines and match lg_method directly
LG_APK    = 0
LG_APW    = 1
LG_TITLE  = 2
LG_AUTH   = 3
LG_PASS   = 4
LG_HELP   = 5
LG_NONE   = 6
LG_REVON  = 7
LG_REVOFF = 8
LG_MENU   = 9
LG_CONN   = 10
LG_PASSW  = 11
LG_PK     = 12
LG_PW     = 13

.segment "BSS2"
lg_method:  .res 1      ; 0 = public key, 1 = password
lg_field:   .res 1      ; 0 = user, 1 = auth method, 2 = password
lg_flags:   .res 1      ; bit 0 dirty, bit 1 done
lg_tmp:     .res 1
lg_lens:    .res 3      ; [0] user length, [1] unused, [2] password length
lg_pass:    .res PASS_MAX+1

; ---------------------------------------------------------------------------
; login_init: boot hook - user name from SSH_USER, public-key method
; (the rest of the state is zeroed with BSS2 at boot)
; ---------------------------------------------------------------------------
.segment "CLIENT_LOW"
login_init:
    ldx #0
@l:
    lda ssh_user_str,x
    sta auth_user,x
    beq @d
    inx
    cpx #USER_MAX
    bcc @l
    lda #0
    sta auth_user,x
@d:
    stx lg_lens
    rts

; ---------------------------------------------------------------------------
; login_print_menu: boot menu block (printed between s_menu and s_menu_choice)
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHC"
login_print_menu:
    ldx #LG_MENU
    jsr lg_put
    lda #<auth_user
    sta t_pp
    lda #>auth_user
    sta t_pp+1
    jsr t_puts
    ldx lg_method
    jmp lg_put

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
; lg_render: draw the settings form into the terminal grid
; ---------------------------------------------------------------------------
lg_render:
    ldx #LG_TITLE
    jsr lg_put
    lda lg_field
    bne @u
    ldx #LG_REVON
    jsr lg_put
@u:
    lda #<auth_user
    sta t_pp
    lda #>auth_user
    sta t_pp+1
    jsr t_puts
    lda lg_field
    bne @u2
    ldx #LG_REVOFF
    jsr lg_put
@u2:
    ldx #LG_AUTH
    jsr lg_put
    lda lg_field
    cmp #1
    bne @a
    ldx #LG_REVON
    jsr lg_put
@a:
    ldx lg_method
    txa
    clc
    adc #LG_PK
    tax
    jsr lg_put
    lda lg_field
    cmp #1
    bne @a2
    ldx #LG_REVOFF
    jsr lg_put
@a2:
    ldx #LG_PASS
    jsr lg_put
    lda lg_field
    cmp #2
    bne @p
    ldx #LG_REVON
    jsr lg_put
    jsr lg_mask
    ldx #LG_REVOFF
    jsr lg_put
    jmp @help
@p:
    jsr lg_mask
@help:
    ldx #LG_HELP
    jmp lg_put

; ---------------------------------------------------------------------------
; login_build_request: password SSH_MSG_USERAUTH_REQUEST into tx_buf/tx_len
;   RFC 4252 section 8: boolean FALSE (FALSE = no password change request)
;   in : auth_user (NUL-terminated), lg_pass (NUL-terminated)
; ---------------------------------------------------------------------------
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
    ldx #LG_CONN
    jsr lg_wstr
    ldx #LG_PASSW
    jsr lg_wstr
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
; lg_mask: print lg_lens+2 asterisks, or "(none)" when the password is empty
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGH"
lg_mask:
    lda lg_lens+2
    bne @stars
    ldx #LG_NONE
    jmp lg_put
@stars:
    lda lg_lens+2
    sta lg_tmp
@l:
    lda #'*'
    jsr term_putc
    dec lg_tmp
    bne @l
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
    jsr lg_key
    lda lg_flags
    and #2
    bne @done
    lda #1                ; any other key repaints the form
    sta lg_flags
    jmp @loop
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
@done:
    rts

; ---------------------------------------------------------------------------
; lg_key: handle one keyboard byte in A
;   lg_field 0 = user name, 1 = auth method, 2 = password
; ---------------------------------------------------------------------------
.segment "CLIENT_HIGHB"
lg_key:
    cmp #$0D
    bne @k0
    lda #2                ; RETURN: save and return to the menu
    sta lg_flags
    rts
@k0:
    cmp #$1B
    bne @k1
    jmp lg_esc
@k1:
    cmp #$7F
    bne @k2
    jmp @del
@k2:
    cmp #' '
    bne @k3
    jmp @space
@k3:
    cmp #$20
    bcc @ret
    cmp #$7F
    bcs @ret
@txt:
    sta lg_tmp
    ldx lg_field
    cpx #1
    beq @ret              ; no free text in the Auth field
    lda lg_lens,x
    cmp lg_max,x
    bcs @ret
    tay
    lda lg_plo,x
    sta cz_p0
    lda lg_phi,x
    sta cz_p0+1
    lda lg_tmp
    sta (cz_p0),y
    iny
    lda #0
    sta (cz_p0),y
    ldx lg_field
    lda lg_lens,x
    clc
    adc #1
    sta lg_lens,x
@ret:
    rts
@space:
    lda lg_field
    cmp #1
    bne @sp2
    lda lg_method
    eor #1
    sta lg_method
    rts
@sp2:
    lda #' '
    jmp @txt
@del:
    ldx lg_field
    cpx #1
    beq @ret
    lda lg_lens,x
    beq @ret
    sec
    sbc #1
    sta lg_lens,x
    tay
    lda lg_plo,x
    sta cz_p0
    lda lg_phi,x
    sta cz_p0+1
    lda #0
    sta (cz_p0),y
    rts

; lg_wstr: write string table entry X as an SSH string (w_cstr)
.segment "CODE"
lg_wstr:
    lda lg_tab_lo,x
    sta srcp
    lda lg_tab_hi,x
    sta srcp+1
    jmp w_cstr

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
    lda #3
@mu:
    sec
    sbc #1
    jmp @setf
@down:
    lda lg_field
    clc
    adc #1
    cmp #3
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
; strings and constant tables
; ---------------------------------------------------------------------------
.segment "RODATA"

lg_tab_lo:
    .byte <s_lg_apk, <s_lg_apw, <s_lg_title, <s_lg_auth, <s_lg_pass
    .byte <s_lg_help, <s_lg_none, <s_revon, <s_revoff, <s_lg_menu
    .byte <str_ssh_connection, <str_password, <s_lg_pk, <s_lg_pw
lg_tab_hi:
    .byte >s_lg_apk, >s_lg_apw, >s_lg_title, >s_lg_auth, >s_lg_pass
    .byte >s_lg_help, >s_lg_none, >s_revon, >s_revoff, >s_lg_menu
    .byte >str_ssh_connection, >str_password, >s_lg_pk, >s_lg_pw

; per-field tables indexed by lg_field: buffer pointers and length limits
lg_plo:     .byte <auth_user, 0, <lg_pass
lg_phi:     .byte >auth_user, 0, >lg_pass
lg_max:     .byte USER_MAX, 0, PASS_MAX

s_lg_pk:    .byte "public key", 0
s_lg_pw:    .byte "password", 0
s_lg_title: .byte $0D, $0A, "  Login settings", $0D, $0A, $0D, $0A
            .byte "  User:     ", 0
s_lg_auth:  .byte $0D, $0A, "  Auth:     ", 0
s_lg_pass:  .byte $0D, $0A, "  Password: ", 0
s_lg_help:  .byte $0D, $0A, $0D, $0A
            .byte "  UP/DN field  SPACE auth", $0D, $0A
            .byte "  DEL erase  RETURN save", $0D, $0A
            .byte "  RUN/STOP back", 0
s_lg_none:  .byte "(none)", 0
s_revon:    .byte $1B, "[7m", 0
s_revoff:   .byte $1B, "[0m", 0
s_lg_menu:  .byte $0D, $0A, "   5 = Login settings", $0D, $0A
            .byte "       User: ", 0
s_lg_apk:   .byte $0D, $0A, "       Auth: public key", 0
s_lg_apw:   .byte $0D, $0A, "       Auth: password", 0
