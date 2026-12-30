; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; hwcheck.s - Commodore 64 Ultimate hardware prerequisites
;
; The client depends on two C64U settings that are OFF by default:
;
;   Turbo Control = C64U Turbo Registers   $D031 writable (64 MHz, no stalls)
;   RAM Expansion Unit = Enabled           P-256 Lim-Lee comb table, REU bank 2
;
; The boot stub writes $D031 = $8F (src/c64ssh.s BOOT).  $D031 only responds
; when Turbo Control is a registers mode (C64U Turbo Registers / TurboEnable
; Bit); with Off or Manual it reads $FF and the write is ignored.  hw_check
; reads it back and sets HW_TURBO in hw_flags; print_turbo_hint appends a
; two-line hint to the 80-column profile chooser (print_menu) and the login
; form (login.s lg_render) when it is missing.  Turbo is advisory: with
; Manual mode the CPU can still run fast from the menu's CPU Speed item.
;
; The REU is mandatory: ec_precompute_256 builds the P-256 Lim-Lee comb
; table in REU bank 2 offset $0000 (16 KB).  check_prereqs probes bank 2
; with a 4-byte STASH/FETCH round trip at bank-2 offset $7FFC and gates
; run_connection.  The scratch address is outside both the 16 KB comb table
; ($0000-$3FFF) and its cache header ($4000-$402F), so probing never destroys
; a saved table.  A failed probe gates run_connection, so a
; REU-disabled C64U shows setup instructions (result code 12) instead of
; failing later inside KEX.  The probe runs on every connection attempt, so
; enabling the REU in the C64U menu and re-running a profile works without
; reloading the PRG.
;
; C64U notes (firmware 1.2.x):
;   - Turbo Control lives in the "U64 Specific Settings" store; the C64U
;     label is "C64U Turbo Registers" ($D031 index 15 = 64 MHz, bit 7 = 1
;     removes badline/sprite CPU stalls).
;   - RAM Expansion Unit / REU Size live in "Memory & ROMs"; the default
;     REU Size is 2 MB.  Any size >= 256 KB covers bank 2 (128 KB only if
;     the REU aliases bank 2 into bank 0; the probe decides).
; ===========================================================================

.ifndef BUILD40
.import pal_init            ; 80-column build only (amber CRT palette)
.endif
.import t_pp, t_puts
.ifndef BUILD40
.import s_menu, s_menu_choice
.endif

.export hw_init, print_turbo_hint, check_prereqs, hw_flags, reu_wait
.ifndef BUILD40
.export print_menu
.endif

REU_STATUS      = $DF00
REU_COMMAND     = $DF01
REU_C64LO       = $DF02
REU_C64HI       = $DF03
REU_ADDRLO      = $DF04
REU_ADDRMID     = $DF05
REU_ADDRHI      = $DF06
REU_LENLO       = $DF07
REU_LENHI       = $DF08
REU_IRQMASK     = $DF09
REU_ADDRCTL     = $DF0A

TURBO_REG       = $D031
UCI_ID          = $DF1D
UCI_ID_VALUE    = $C9

RES_NO_UCI      = 1
RES_NO_REU      = 12

HW_TURBO        = $01           ; hw_flags bit 0: $D031 writable

.segment "BSS2"
hw_flags:       .res 1
reu_probe:      .res 4

.segment "CODE"

; ---------------------------------------------------------------------------
; hw_init: boot hook, called from client_main where pal_init used to be
; ---------------------------------------------------------------------------
hw_init:
.ifndef BUILD40
    jsr pal_init
.endif
    ; falls through to hw_check

; ---------------------------------------------------------------------------
; hw_check: is $D031 writable?  ($FF = Turbo Control is Off or Manual)
; ---------------------------------------------------------------------------
hw_check:
    lda TURBO_REG
    cmp #$FF
    beq @done
    lda hw_flags
    ora #HW_TURBO
    sta hw_flags
@done:
    rts

; ---------------------------------------------------------------------------
; check_prereqs: called from run_connection before anything else.
; Returns A = 0 when the UCI and the REU are usable, else the result code:
;   1  no UCI (Command Interface disabled / not a C64 Ultimate)
;   12 no REU in bank 2 (RAM Expansion Unit disabled or too small)
; ---------------------------------------------------------------------------
check_prereqs:
    lda UCI_ID
    cmp #UCI_ID_VALUE
    beq @uci_ok
    lda #RES_NO_UCI
    rts
@uci_ok:
    ; REU probe: STASH a 4-byte signature into REU bank 2 offset $7FFC,
    ; clear the RAM buffer, FETCH it back.  With the REU disabled the registers are
    ; open bus / ignored: the DMA does nothing and the buffer stays zero.
    ; The register set must be written again before EACH command: after a
    ; transfer the REU leaves $DF02/$DF03 and $DF04-$DF06 pointing one past
    ; the last byte and the length register at 1, so a second command without
    ; them continues past the block instead of repeating it.
    ldx #3
@seed:
    lda reu_magic,x
    sta reu_probe,x
    dex
    bpl @seed
    jsr reu_probe_setup
    lda #$90                 ; STASH + execute
    sta REU_COMMAND
    jsr reu_wait
    lda #0
    sta reu_probe
    sta reu_probe+1
    sta reu_probe+2
    sta reu_probe+3
    jsr reu_probe_setup      ; the STASH advanced the address registers
    lda #$91                 ; FETCH + execute
    sta REU_COMMAND
    jsr reu_wait
    ldx #3
@cmp:
    lda reu_probe,x
    cmp reu_magic,x
    bne @no_reu
    dex
    bpl @cmp
    lda #0
    rts
@no_reu:
    lda #RES_NO_REU
    rts

; reu_probe_setup: point the REU at reu_probe <-> $027FFC, 4 bytes, both
; addresses incrementing, interrupts masked.  Called before every command.
reu_probe_setup:
    lda #<reu_probe
    sta REU_C64LO
    lda #>reu_probe
    sta REU_C64HI
    lda #0
    sta REU_ADDRCTL          ; increment both addresses
    sta REU_IRQMASK          ; mask all REU interrupts
    sta REU_LENHI
    lda #$FC
    sta REU_ADDRLO
    lda #$7F                 ; REU bank 2, offset $7FFC (dedicated scratch)
    sta REU_ADDRMID
    lda #$02
    sta REU_ADDRHI
    lda #4
    sta REU_LENLO
    rts

; reu_wait: poll $DF00 bit 6 (END OF BLOCK); bounded (~55k cycles at most,
; so a disabled/absent REU never hangs the probe)
reu_wait:
    ldx #16
    ldy #0
@l:
    lda REU_STATUS
    and #$40
    bne @ok
    dey
    bne @l
    dex
    bne @l
@ok:
    rts

reu_magic:
    .byte $A5, $5A, $C3, $3C

.ifndef BUILD40
; ---------------------------------------------------------------------------
; print_menu: 80-column profile chooser, followed by the turbo hint when
; turbo registers are not reachable
; ---------------------------------------------------------------------------
print_menu:
    lda #<s_menu
    sta t_pp
    lda #>s_menu
    sta t_pp+1
    jsr t_puts
    lda #<s_menu_choice
    sta t_pp
    lda #>s_menu_choice
    sta t_pp+1
    jsr t_puts
    jmp print_turbo_hint
.endif

; ---------------------------------------------------------------------------
; print_turbo_hint: print the turbo warning when $D031 is not writable
; (called from print_menu in the 80-column build and from lg_render in
; login.s for both builds)
; ---------------------------------------------------------------------------
print_turbo_hint:
    lda hw_flags
    and #HW_TURBO
    bne @done
    lda #<s_warn_turbo
    sta t_pp
    lda #>s_warn_turbo
    sta t_pp+1
    jmp t_puts
@done:
    rts

.segment "RODATA"

s_warn_turbo:
    .byte $0D, $0A
    .byte "!! Turbo off: F2 > Turbo Control >", $0D, $0A
    .byte "   C64U Turbo Registers (64 MHz).", $0D, $0A, 0
