; SPDX-License-Identifier: GPL-3.0-or-later
; ===========================================================================
; reu_cache.s - persistent P-256 Lim-Lee comb table validation
;
; c64-nist-curves builds a deterministic 16 KB table in REU bank 2 offset 0.
; The C64U's REU survives resets, so keep a versioned header immediately after
; it and trust the table only when SHA-256(table) matches the saved digest.
; Zeroed, stale, partially written, garbage, and corrupted REU contents all
; take the caller's normal ec_precompute_256 rebuild path.
;
; REU bank 2 layout:
;   $0000-$3FFF  c64-nist-curves P-256 comb table (16 KB)
;   $4000-$402F  cache header (48 bytes)
;   $7FFC-$7FFF  hwcheck.s STASH/FETCH probe scratch (never the table/header)
;
; Header:
;   +0   7 bytes  "C64P256"
;   +7   1 byte   cache format version
;   +8   4 bytes  library major/minor/patch/ABI versions
;   +12  2 bytes  table size ($4000, little-endian)
;   +14  2 bytes  reserved, zero
;   +16 32 bytes  SHA-256 of the complete table
;
; rx_pkt is a 256-byte FETCH staging buffer and resp_buf holds the header.
; Both are dead before networking starts, so this needs no additional BSS.
; ===========================================================================

.import rx_pkt, resp_buf
.import reu_wait
.import sha256_init, sha256_update, sha256_final, sha256_digest
.importzp sha2_src, sha2_len
.importzp cz_a

.import LIB_NISTCURVES_VERSION_MAJOR, LIB_NISTCURVES_VERSION_MINOR
.import LIB_NISTCURVES_VERSION_PATCH, LIB_NISTCURVES_ABI_VERSION
.import LIB_NISTCURVES_REU_BANK_COMB, LIB_NISTCURVES_REU_OFFSET_COMB_P256
.import LIB_NISTCURVES_PRECALC_lim_lee_comb_p256_SIZE

.assert LIB_NISTCURVES_REU_BANK_COMB = 2, lderror, "P-256 cache expects REU bank 2"
.assert LIB_NISTCURVES_REU_OFFSET_COMB_P256 = 0, lderror, "P-256 cache expects table offset 0"
.assert LIB_NISTCURVES_PRECALC_lim_lee_comb_p256_SIZE = $4000, lderror, "P-256 cache expects a 16 KB table"

.export comb_cache_valid, comb_cache_store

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

CACHE_HEADER_MID = $40
CACHE_PAGES      = $40

.segment "CLIENT_BANK"

; ---------------------------------------------------------------------------
; comb_cache_valid: C=0 only when identity, versions, size and digest all match
; ---------------------------------------------------------------------------
comb_cache_valid:
    lda #$91                     ; FETCH cache header into resp_buf
    jsr comb_header_dma
    ldx #15
@identity:
    lda resp_buf,x
    cmp comb_cache_id,x
    bne @invalid
    dex
    bpl @identity
    jsr comb_hash
    ldx #31
@digest:
    lda sha256_digest,x
    cmp resp_buf+16,x
    bne @invalid
    dex
    bpl @digest
    clc
    rts
@invalid:
    sec
    rts

; ---------------------------------------------------------------------------
; comb_cache_store: hash a freshly built table and publish a complete header
; ---------------------------------------------------------------------------
comb_cache_store:
    jsr comb_hash
    ldx #15
@identity:
    lda comb_cache_id,x
    sta resp_buf,x
    dex
    bpl @identity
    ldx #31
@digest:
    lda sha256_digest,x
    sta resp_buf+16,x
    dex
    bpl @digest
    lda #$90                     ; STASH only after table and digest are complete
    ; fall through

; comb_header_dma: A = $90 STASH / $91 FETCH, resp_buf <-> REU $024000, 48 B
comb_header_dma:
    pha
    lda #<resp_buf
    sta REU_C64LO
    lda #>resp_buf
    sta REU_C64HI
    lda #0
    sta REU_ADDRLO
    sta REU_ADDRCTL              ; increment both addresses
    sta REU_IRQMASK              ; mask all REU interrupts
    sta REU_LENHI
    lda #CACHE_HEADER_MID
    sta REU_ADDRMID
    lda #2
    sta REU_ADDRHI
    lda #48
    sta REU_LENLO
    pla
    sta REU_COMMAND
    jmp reu_wait

; ---------------------------------------------------------------------------
; comb_hash: SHA-256 over REU $020000-$023FFF, fetched one page at a time
; ---------------------------------------------------------------------------
comb_hash:
    jsr sha256_init
    lda #0
    sta cz_a
@page:
    lda #<rx_pkt
    sta REU_C64LO
    lda #>rx_pkt
    sta REU_C64HI
    lda #0
    sta REU_ADDRLO
    sta REU_ADDRCTL
    sta REU_IRQMASK
    sta REU_LENLO                ; 256 bytes
    lda cz_a
    sta REU_ADDRMID
    lda #2
    sta REU_ADDRHI
    lda #1
    sta REU_LENHI
    lda #$91
    sta REU_COMMAND
    jsr reu_wait

    lda #<rx_pkt
    sta sha2_src
    lda #>rx_pkt
    sta sha2_src+1
    lda #0
    sta sha2_len
    lda #1
    sta sha2_len+1
    jsr sha256_update
    inc cz_a
    lda cz_a
    cmp #CACHE_PAGES
    bne @page
    jmp sha256_final

.segment "RODATA"
comb_cache_id:
    .byte "C64P256", 1
    .byte <LIB_NISTCURVES_VERSION_MAJOR, <LIB_NISTCURVES_VERSION_MINOR
    .byte <LIB_NISTCURVES_VERSION_PATCH, <LIB_NISTCURVES_ABI_VERSION
    .word $4000, 0
