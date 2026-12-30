; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; hostkeys.s - known-host table for the TOFU prompt (REU bank 3)
;
; After the user accepts a server's host key at the TOFU prompt, remember
; (host, port, SHA-256 of the host key blob K_S) in REU bank 3 so later
; connections to the same host:port do not ask again.  This matters for
; servers with a short LoginGraceTime (OpenSSH closes a connection whose
; authentication has not finished in time; some servers set 20 s): the
; handshake takes ~15 s on a 64 MHz C64, so waiting for a human answer at the
; prompt leaves very little of the grace window.  A remembered key also turns
; a changed host key into a loud warning instead of a silent first-use trust.
;
; REU bank 3 holds KH_SLOTS (16) fixed 128-byte slots; slot i starts at bank
; 3 offset i*128 (address $030000 + i*128, so address low byte = (i & 1)<<7
; and address mid byte = i >> 1).  Banks 0-2 belong to c64-nist-curves.
; Record layout (92 bytes used of each 128-byte slot):
;   +0   8  magic "C64KHOST"
;   +8   1  record format version (1)
;   +9   1  reserved (0)
;   +10 16  host text (the raw 16-byte srv_host buffer, NUL padded)
;   +26  2  port (little-endian)
;   +28 32  SHA-256 of the server host key blob K_S (hostkey_hash)
;   +60 32  SHA-256 over record bytes +0..+59 (rejects partial/garbage REU)
;
; A slot whose magic/version/digest do not validate is empty.  kh_check scans
; the slots for srv_host:srv_port_num; kh_store updates the matching slot in
; place, else uses the first empty slot, else overwrites slot 0 (table full).
; Accepting host keys for other servers (tests, several machines) therefore
; does not displace a server that was already remembered.
;
; rx_pkt is the 92-byte DMA staging buffer: it is dead between the
; KEX_ECDH_REPLY parsing and the NEWKEYS receive (at the TOFU prompt; resp_buf
; is NOT free here: the next packets may already be buffered in it).
;
; Public interface:
;   kh_check  A = KH_NONE / KH_MATCH / KH_CHANGED for srv_host:srv_port_num
;             against hostkey_hash (call after the fingerprint is computed)
;   kh_store  store the current host:port + hostkey_hash record (bank 3)
;   kh_prompt TOFU prompt for the host key already on screen (c64ssh.s)
; ===========================================================================

.import rx_pkt
.import srv_host, srv_port_num, hostkey_hash, kh_slot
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
KH_SLOTS    = 16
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
; kh_dma: A = $90 STASH / $91 FETCH, rx_pkt <-> REU bank 3 slot kh_slot,
; 92 bytes (the REU address/length registers advance after a transfer, so
; they are rewritten for every command)
; ---------------------------------------------------------------------------
kh_dma:
    pha
    lda #<rx_pkt
    sta REU_C64LO
    lda #>rx_pkt
    sta REU_C64HI
    lda kh_slot
    lsr a                        ; address mid byte = slot >> 1
    sta REU_ADDRMID
    lda #0
    ror a                        ; address low byte = (slot & 1) << 7
    sta REU_ADDRLO
    lda #0                       ; A is $80 for odd slots: reload 0
    sta REU_IRQMASK              ; mask all REU interrupts
    sta REU_LENHI
    sta REU_ADDRCTL              ; increment both addresses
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
; kh_fetch_valid: FETCH slot kh_slot into rx_pkt and validate it.
;   out: A = 1 valid record (magic, version, reserved 0, digest matches)
;        A = 0 empty / invalid / garbage slot
; ---------------------------------------------------------------------------
kh_fetch_valid:
    lda #KH_FETCH
    jsr kh_dma
    ldx #7
@magic:
    lda rx_pkt,x
    cmp kh_magic,x
    bne @bad
    dex
    bpl @magic
    lda rx_pkt+KH_VER_OFF
    cmp #1
    bne @bad
    lda rx_pkt+KH_RSV_OFF
    bne @bad
    jsr kh_prefix_hash
    ldx #31
@dig:
    lda rx_pkt+KH_DIG_OFF,x
    cmp sha256_digest,x
    bne @bad
    dex
    bpl @dig
    lda #1
    rts
@bad:
    lda #0
    rts

; ---------------------------------------------------------------------------
; kh_host_match: A = 1 if the validated record in rx_pkt is for
; srv_host:srv_port_num, else 0.  (Preserves rx_pkt.)
; ---------------------------------------------------------------------------
kh_host_match:
    ldx #KH_HOST_LEN-1
@host:
    lda rx_pkt+KH_HOST_OFF,x
    cmp srv_host,x
    bne @no
    dex
    bpl @host
    lda rx_pkt+KH_PORT_OFF
    cmp srv_port_num
    bne @no
    lda rx_pkt+KH_PORT_OFF+1
    cmp srv_port_num+1
    bne @no
    lda #1
    rts
@no:
    lda #0
    rts

; ---------------------------------------------------------------------------
; kh_check: look up (srv_host, srv_port_num) in the REU known-host table
;   in : hostkey_hash (SHA-256 of K_S)
;   out: A = KH_NONE    no valid record for this host:port (new host)
;            KH_MATCH   record valid, same host key
;            KH_CHANGED record valid, host:port matches, host key differs
; ---------------------------------------------------------------------------
kh_check:
    lda #0
    sta kh_slot
@next:
    jsr kh_fetch_valid
    beq @miss
    jsr kh_host_match
    beq @miss
    ; host:port matches -> compare the host key hash
    ldx #31
@key:
    lda rx_pkt+KH_HASH_OFF,x
    cmp hostkey_hash,x
    bne @changed
    dex
    bpl @key
    lda #KH_MATCH
    rts
@miss:
    inc kh_slot
    lda kh_slot
    cmp #KH_SLOTS
    bcc @next
    lda #KH_NONE
    rts
@changed:
    lda #KH_CHANGED
    rts

; ---------------------------------------------------------------------------
; kh_store: write the known-host record for (srv_host, srv_port_num,
; hostkey_hash) to REU bank 3 (best effort, no error return).
;   slot holding this host:port (update in place), else first empty slot,
;   else slot 0 (table full).  In BANK's CODE: CLIENT_HIGH2 must fit the
;   40-col build's HIGH area.
; ---------------------------------------------------------------------------
.segment "CODE"
kh_store:
    ; 1) existing slot for this host:port?
    lda #0
    sta kh_slot
@find:
    jsr kh_fetch_valid
    beq @nomatch
    jsr kh_host_match
    bne @found
@nomatch:
    inc kh_slot
    lda kh_slot
    cmp #KH_SLOTS
    bcc @find
    ; 2) first empty/invalid slot
    lda #0
    sta kh_slot
@free:
    jsr kh_fetch_valid
    beq @found
    inc kh_slot
    lda kh_slot
    cmp #KH_SLOTS
    bcc @free
    ; 3) table full: evict slot 0
    lda #0
    sta kh_slot
@found:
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

.segment "CLIENT_HIGH2"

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
