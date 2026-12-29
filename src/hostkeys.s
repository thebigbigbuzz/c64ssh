; ===========================================================================
; hostkeys.s - known-host memory for the TOFU prompt (REU bank 3)
;
; After the user accepts a server's host key at the TOFU prompt, remember
; (host, port, SHA-256 of the host key blob K_S) in REU bank 3 so the next
; connection to the same host:port does not ask again.  This matters for
; servers with a short LoginGraceTime (OpenSSH closes a connection whose
; authentication has not finished in time; some servers set 20 s): the
; handshake takes ~15 s on a 64 MHz C64, so waiting for a human answer at the
; prompt leaves very little of the grace window.  A remembered key also turns
; a changed host key into a loud warning instead of a silent first-use trust.
;
; REU bank 3, offset 0 (92 bytes).  Banks 0-2 belong to c64-nist-curves.
;   +0   8  magic "C64KHOST"
;   +8   1  record format version (1)
;   +9   1  reserved (0)
;   +10 16  host text (the raw 16-byte srv_host buffer, NUL padded)
;   +26  2  port (little-endian)
;   +28 32  SHA-256 of the server host key blob K_S (hostkey_hash)
;   +60 32  SHA-256 over record bytes +0..+59 (rejects partial/garbage REU)
;
; rx_pkt is the 92-byte DMA staging buffer: it is dead between the
; KEX_ECDH_REPLY parsing and the NEWKEYS receive (resp_buf is NOT free here:
; the next packets may already be buffered in it).
;
; Public interface:
;   kh_check  A = KH_NONE / KH_MATCH / KH_CHANGED for srv_host:srv_port_num
;             against hostkey_hash (call after the fingerprint is computed)
;   kh_store  store the current host:port + hostkey_hash record (bank 3)
; ===========================================================================

.import rx_pkt
.import srv_host, srv_port_num, hostkey_hash
.import reu_wait
.import sha256_init, sha256_update, sha256_final, sha256_digest
.importzp sha2_src, sha2_len
.import t_puts, t_pp, render_dirty, kbd_wait_ascii

.export kh_check, kh_store, kh_prompt
.export KH_NONE, KH_MATCH, KH_CHANGED

KH_NONE     = 0
KH_MATCH    = 1
KH_CHANGED  = 2

KH_BANK     = 3
KH_REC      = 92
KH_VER_OFF  = 8
KH_RSV_OFF  = 9
KH_HOST_OFF = 10
KH_PORT_OFF = 26
KH_HASH_OFF = 28
KH_DIG_OFF  = 60
KH_HOST_LEN = 16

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

KH_FETCH    = $91
KH_STASH    = $90

.segment "CLIENT_HIGH2"

; ---------------------------------------------------------------------------
; kh_dma: A = $90 STASH / $91 FETCH, rx_pkt <-> REU bank 3 offset 0, 92 bytes
; (the REU address/length registers advance after a transfer, so they are
; rewritten for every command)
; ---------------------------------------------------------------------------
kh_dma:
    pha
    lda #<rx_pkt
    sta REU_C64LO
    lda #>rx_pkt
    sta REU_C64HI
    lda #0
    sta REU_ADDRLO
    sta REU_ADDRCTL              ; increment both addresses
    sta REU_IRQMASK              ; mask all REU interrupts
    sta REU_LENHI
    sta REU_ADDRMID
    lda #KH_BANK
    sta REU_ADDRHI
    lda #KH_REC
    sta REU_LENLO
    pla
    sta REU_COMMAND
    jmp reu_wait

; ---------------------------------------------------------------------------
; kh_prefix_hash: SHA-256 over rx_pkt[0..59] -> sha256_digest
; ---------------------------------------------------------------------------
kh_prefix_hash:
    jsr sha256_init
    lda #<rx_pkt
    sta sha2_src
    lda #>rx_pkt
    sta sha2_src+1
    lda #KH_DIG_OFF
    sta sha2_len
    lda #0
    sta sha2_len+1
    jsr sha256_update
    jmp sha256_final

; ---------------------------------------------------------------------------
; kh_check: look up (srv_host, srv_port_num) in the REU known-host record
;   in : hostkey_hash (SHA-256 of K_S)
;   out: A = KH_NONE    no valid record for this host:port (new host)
;            KH_MATCH   record valid, same host key
;            KH_CHANGED record valid, host:port matches, host key differs
; ---------------------------------------------------------------------------
kh_check:
    lda #KH_FETCH
    jsr kh_dma
    ; magic "C64KHOST"
    ldx #7
@magic:
    lda rx_pkt,x
    cmp kh_magic,x
    bne @none
    dex
    bpl @magic
    lda rx_pkt+KH_VER_OFF
    cmp #1
    bne @none
    lda rx_pkt+KH_RSV_OFF
    bne @none
    ; record digest over +0..+59
    jsr kh_prefix_hash
    ldx #31
@dig:
    lda rx_pkt+KH_DIG_OFF,x
    cmp sha256_digest,x
    bne @none
    dex
    bpl @dig
    ; host text (16 bytes, raw srv_host buffer)
    ldx #KH_HOST_LEN-1
@host:
    lda rx_pkt+KH_HOST_OFF,x
    cmp srv_host,x
    bne @none
    dex
    bpl @host
    ; port (little-endian)
    lda rx_pkt+KH_PORT_OFF
    cmp srv_port_num
    bne @none
    lda rx_pkt+KH_PORT_OFF+1
    cmp srv_port_num+1
    bne @none
    ; host key hash
    ldx #31
@key:
    lda rx_pkt+KH_HASH_OFF,x
    cmp hostkey_hash,x
    bne @changed
    dex
    bpl @key
    lda #KH_MATCH
    rts
@changed:
    lda #KH_CHANGED
    rts
@none:
    lda #KH_NONE
    rts

; ---------------------------------------------------------------------------
; kh_store: write the known-host record for (srv_host, srv_port_num,
; hostkey_hash) to REU bank 3 offset 0 (best effort, no error return)
; ---------------------------------------------------------------------------
kh_store:
    ldx #7
@magic:
    lda kh_magic,x
    sta rx_pkt,x
    dex
    bpl @magic
    lda #1
    sta rx_pkt+KH_VER_OFF
    lda #0
    sta rx_pkt+KH_RSV_OFF
    ldx #KH_HOST_LEN-1
@host:
    lda srv_host,x
    sta rx_pkt+KH_HOST_OFF,x
    dex
    bpl @host
    lda srv_port_num
    sta rx_pkt+KH_PORT_OFF
    lda srv_port_num+1
    sta rx_pkt+KH_PORT_OFF+1
    ldx #31
@key:
    lda hostkey_hash,x
    sta rx_pkt+KH_HASH_OFF,x
    dex
    bpl @key
    ; digest last, so a partial write never validates
    jsr kh_prefix_hash
    ldx #31
@dig:
    lda sha256_digest,x
    sta rx_pkt+KH_DIG_OFF,x
    dex
    bpl @dig
    lda #KH_STASH
    jmp kh_dma

; ---------------------------------------------------------------------------
; kh_prompt: known-host check + TOFU decision for the fingerprint already on
; screen (c64ssh.s printed "Host key:\nSHA256:<b64>").
;   out: C=0 accepted (and remembered), C=1 rejected
; ---------------------------------------------------------------------------
kh_prompt:
    jsr kh_check
    cmp #KH_MATCH
    beq @known
    cmp #KH_CHANGED
    beq @changed
    lda #<kh_s_prompt
    sta t_pp
    lda #>kh_s_prompt
    sta t_pp+1
    jsr t_puts
    jsr render_dirty
@wait:
    jsr kbd_wait_ascii
    bcc @no
    cmp #'y'
    beq @yes
    cmp #'Y'
    beq @yes
    cmp #'n'
    beq @no
    cmp #'N'
    beq @no
    jmp @wait
@known:
    lda #<kh_s_known
    sta t_pp
    lda #>kh_s_known
    sta t_pp+1
    jsr t_puts
    jsr render_dirty
    clc
    rts
@changed:
    lda #<kh_s_changed
    sta t_pp
    lda #>kh_s_changed
    sta t_pp+1
    jsr t_puts
    lda #<kh_s_prompt
    sta t_pp
    lda #>kh_s_prompt
    sta t_pp+1
    jsr t_puts
    jsr render_dirty
    jmp @wait
@yes:
    jsr kh_store
    clc
    rts
@no:
    sec
    rts

; --- strings (kept in HIGH with the code: BANK/LOW stay within their limits) --
kh_magic:
    .byte "C64KHOST"
kh_s_prompt:
    .byte $0D, $0A, $0D, $0A, "Trust this host key? (Y/N) ", 0
kh_s_known:
    .byte " (known host)", $0D, $0A, 0
kh_s_changed:
    .byte $0D, $0A, "WARNING: host key changed!", $0D, $0A, 0
