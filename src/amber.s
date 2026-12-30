; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; amber.s - amber CRT palette option (C64 Ultimate UCI Control target)
;
; The M0 video spike's amber mode redefines C64 colour 7 (stock yellow $70)
; to true amber RGB FF B0 00 through the UCI Control target:
;   GET_PALETTE        $04 $51          -> 16 x RGB bytes
;   SET_PALETTE_COLOR  $04 $53 <i> <R> <G> <B>
;   RESET_PALETTE      $04 $54
;
; pal_init probes GET_PALETTE and saves the palette entry for colour 7;
; amber_apply sets it to FF B0 00; amber_release restores the saved RGB
; (falling back to RESET_PALETTE if the restore command fails).  When the
; firmware has no palette commands, amber_apply is a no-op and the 80-col
; amber profile uses the stock yellow $70 (as in M0).
; ===========================================================================

.import uci_settle, uci_begin, uci_put, uci_push_wait, uci_check_err
.import uci_read_resp, uci_drain_resp, uci_drain_status, uci_ack
.import uci_status_is_ok
.import pal_ok, amber_on, pal_saved, pal_buf, pal_idx, pal_r, pal_g, pal_b
.import pal_count, uci_resp_count, uci_tmpa, uci_tmpb, uci_tmpc
.import uci_status_buf, uci_status_len, resp_ptr, resp_max
.importzp cz_p0, cz_p1

.export pal_init, amber_apply, amber_release

UCI_STATUS      = $DF1C
UCI_CONTROL     = $DF1C
UCI_ID          = $DF1D
UCI_RESP_DATA   = $DF1E
UCI_STATUS_DATA = $DF1F

UCI_ID_VALUE      = $C9
UCI_STAT_DATA_AV  = $80
UCI_STAT_STAT_AV  = $40
UCI_STAT_ERROR    = $08
UCI_CTRL_PUSH_CMD = $01
UCI_CTRL_DATA_ACC = $02
UCI_CTRL_ABORT    = $04
UCI_CTRL_CLR_ERR  = $08

UCI_TARGET_CONTROL       = $04
UCI_CMD_GET_PALETTE      = $51
UCI_CMD_SET_PALETTE_COLOR= $53
UCI_CMD_RESET_PALETTE    = $54

AMBER_INDEX = $07
AMBER_R     = $FF
AMBER_G     = $B0
AMBER_B     = $00

.segment "CODE"

; pal_init: probe UCI palette support and remember colour 7's current RGB
pal_init:
    lda #0
    sta pal_ok
    sta amber_on
    lda UCI_ID
    cmp #UCI_ID_VALUE
    bne @done

    lda #UCI_CTRL_ABORT
    sta UCI_CONTROL
    jsr uci_settle

    lda #UCI_TARGET_CONTROL
    jsr uci_begin
    lda #UCI_CMD_GET_PALETTE
    jsr uci_put
    jsr uci_push_wait
    bcs @quiet
    jsr uci_check_err
    bcs @quiet

    ; read up to 48 bytes into pal_buf using the shared read routine
    lda #<pal_buf
    sta resp_ptr
    lda #>pal_buf
    sta resp_ptr+1
    lda #48
    sta resp_max
    lda #0
    sta resp_max+1
    jsr uci_read_resp
    jsr uci_drain_resp
    jsr uci_drain_status
    jsr uci_status_is_ok
    php
    jsr uci_ack
    plp
    bcc @done
    lda uci_resp_count
    cmp #48
    bne @done
    lda uci_resp_count+1
    bne @done
    lda pal_buf + (AMBER_INDEX * 3) + 0
    sta pal_saved+0
    lda pal_buf + (AMBER_INDEX * 3) + 1
    sta pal_saved+1
    lda pal_buf + (AMBER_INDEX * 3) + 2
    sta pal_saved+2
    lda #1
    sta pal_ok
    rts
@quiet:
    lda #UCI_CTRL_CLR_ERR
    sta UCI_CONTROL
    jsr uci_settle
    jsr uci_ack
@done:
    rts

; amber_apply: switch colour 7 to RGB FF B0 00 when supported
amber_apply:
    lda amber_on
    bne @done
    lda pal_ok
    beq @done
    lda #AMBER_INDEX
    sta pal_idx
    lda #AMBER_R
    sta pal_r
    lda #AMBER_G
    sta pal_g
    lda #AMBER_B
    sta pal_b
    jsr uci_set_color
    bcs @done
    lda #1
    sta amber_on
@done:
    rts

; amber_release: restore the saved RGB (or reset palette as a last resort)
amber_release:
    lda amber_on
    beq @done
    lda #0
    sta amber_on
    lda #AMBER_INDEX
    sta pal_idx
    lda pal_saved+0
    sta pal_r
    lda pal_saved+1
    sta pal_g
    lda pal_saved+2
    sta pal_b
    jsr uci_set_color
    bcc @done
    jsr uci_reset_palette
@done:
    rts

; uci_set_color: $04 $53 <index> <R> <G> <B>; C=0 on 00,OK reply
uci_set_color:
    lda #UCI_TARGET_CONTROL
    jsr uci_begin
    lda #UCI_CMD_SET_PALETTE_COLOR
    jsr uci_put
    lda pal_idx
    jsr uci_put
    lda pal_r
    jsr uci_put
    lda pal_g
    jsr uci_put
    lda pal_b
    jsr uci_put
    jsr uci_push_wait
    bcs @fail_ack
    jsr uci_check_err
    bcs @fail_ack
    jsr uci_drain_resp
    jsr uci_drain_status
    jsr uci_status_is_ok
    php
    jsr uci_ack
    plp
    bcc @fail_ack
    clc
    rts
@fail_ack:
    jsr uci_ack
    sec
    rts

; uci_reset_palette: $04 $54; best effort
uci_reset_palette:
    lda #UCI_TARGET_CONTROL
    jsr uci_begin
    lda #UCI_CMD_RESET_PALETTE
    jsr uci_put
    jsr uci_push_wait
    bcs @quiet
    jsr uci_check_err
    jsr uci_drain_resp
    jsr uci_drain_status
@quiet:
    jmp uci_ack
