/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tools/emu6502.c - small, fast NMOS 6502 emulator for C64SSH test harnesses.
 *
 * The crypto and KEX tests execute hundreds of millions of 6502 cycles, which
 * is impractically slow under py65.  This emulator provides:
 *   - flat 64 KB RAM
 *   - all official NMOS 6502 opcodes (binary + decimal ADC/SBC)
 *   - a minimal REU model sufficient for c64-nist-curves' comb table
 *     (STASH $B0 / FETCH $B1 with autoload, 16 MB REU RAM, status $DF00)
 *   - a halt sentinel: any write to $DFFF stops execution
 *   - input injection and memory dumping on the command line
 *   - an optional mock C64 Ultimate Command Interface at $DF1C-$DF1F
 *     (--uci): IDENTIFY=$C9, Network target OPEN_TCP/CLOSE/READ/WRITE/
 *     GET_RANDOM backed by a real POSIX TCP socket, Control target palette
 *     GET_PALETTE/SET_PALETTE_COLOR/RESET_PALETTE (for the amber profile)
 *   - a CIA1 keyboard matrix at $DC00/$DC01 and a TOD clock at $DC08-$DC0B
 *     so scripts can type into the client (--ctl reads commands on stdin);
 *     the TOD ticks with emulated time (100k instructions per tenth) unless
 *     EMU_TOD_REAL=1 is set, in which case it ticks with wall-clock time
 *     like the real CIA (used by tests that face a real sshd)
 *   - a picture-level VIC-II ($D000-$D02E + $DD00 bank bits): the control
 *     interface's `frame FILE` renders what a real VIC-II would show from
 *     the current memory + registers (standard/multicolour/ECM text,
 *     hires/multicolour bitmap, VIC bank, $D018 matrix/bitmap/char base,
 *     border/background colours) as a 320x200 PPM using the UCI palette.
 *     Character modes fetch glyphs from the `--charrom FILE` image when the
 *     character base is $1000/$1800 (the C64 character ROM), else from RAM.
 *     This is what catches renderer layout bugs: a hires bitmap cell is 8
 *     consecutive bytes (bitmap + row*320 + col*8 + py), exactly like a
 *     character fetch - NOT 40 bytes per pixel row, which scrambles every
 *     glyph on a real VIC-II.
 *   - the CPU port ($01) PLA gate for $D000-$DFFF: with LORAM=HIRAM=0 the
 *     whole I/O area is plain RAM (CHAREN is ignored), so an $01 = $34 boot
 *     stub leaves the VIC/CIA/REU/UCI unreachable on a real C64/C64U.  That
 *     real-hardware bug is modelled here, which is what makes the tests
 *     notice it.  $01 starts at $37 (the KERNAL boot state); the BASIC and
 *     KERNAL ROM overlays at $A000-$BFFF / $E000-$FFFF are not modelled -
 *     those ranges always read and write mem[].
 *
 * It is a development/test tool only; it is not a cycle-accurate C64.
 *
 * Build:  cc -O2 -o build/emu6502 tools/emu6502.c
 * Usage:  emu6502 [options] prog.prg [entry]
 *   --max N               instruction limit (default 2,000,000,000)
 *   --load ADDR           load raw binary at ADDR (default: PRG header)
 *   --inject ADDR:FILE    load FILE bytes at ADDR (repeatable)
 *   --dump ADDR:LEN:FILE  write LEN bytes at ADDR to FILE at halt (repeatable)
 *   --reu-load ADDR:FILE  preload FILE at 24-bit REU address ADDR
 *   --reu-save ADDR:LEN:FILE
 *                         save a 24-bit REU range at halt (repeatable)
 *   --trap ADDR           stop when PC reaches ADDR (e.g. a `jmp *` self-trap
 *                         in a CPU test suite) and report the instruction count
 *   --uci                 enable the mock UCI device at $DF1C-$DF1F
 *   --no-reu              REU disabled, like a default C64U ($DF00-$DF0A read
 *                         $FF and ignore writes; the client must detect it)
 *   --reu-banks N         REU size in 64 KB banks (1..256, default 256 =
 *                         16 MB, the C64U maximum); addresses above the size
 *                         alias modulo N*64 KB, like the C64U's REU Size
 *                         setting (e.g. --reu-banks 32 = 2 MB)
 *   --no-turbo            Turbo Control Off/Manual, like a default C64U
 *                         ($D031 reads $FF and ignores writes)
 *   --charrom FILE        4 KB C64 character ROM image for char-mode frames
 *   --ctl                 read control commands from stdin while running:
 *                           tap <key> [hold] | down <key> | up <key>
 *                           type <text>\n | dump ADDR:LEN:FILE |
                           palette FILE | watch ADDR:LEN |
 *                           poke ADDR BYTE [ADDR BYTE ...] |
 *                           frame FILE | quit
 *                         (poke writes through the bus model, so `poke 1 34`
 *                          hides the I/O area the way the CPU port does)
 *                         (watch prints CPU writes in ADDR..ADDR+LEN-1 with
 *                          the instruction count, up to 2000 hits)
 *                         (<key> is a single ASCII char or one of: return,
 *                          space, del, lshift, rshift, ctrl, c=, runstop, home)
 *   --quiet               suppress the summary line
 */

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define FLAG_C 0x01
#define FLAG_Z 0x02
#define FLAG_I 0x04
#define FLAG_D 0x08
#define FLAG_B 0x10
#define FLAG_U 0x20
#define FLAG_V 0x40
#define FLAG_N 0x80

static uint8_t mem[65536];
static uint8_t *reu; /* 16 MB, allocated lazily */
static uint8_t reu_regs[16];
static uint8_t reu_shadow[16]; /* reload copies of $DF02-$DF08 (autoload) */
static uint8_t reu_status;
static int reu_on = 1;   /* --no-reu: emulate RAM Expansion Unit = Disabled */
static int reu_banks = 256; /* --reu-banks: physical REU size in 64 KB banks */
static int turbo_on = 1; /* --no-turbo: emulate Turbo Control = Off/Manual */
static int halted;

static int reu_alloc(void) {
    if (!reu) {
        reu = (uint8_t *)calloc(1, 1 << 24);
        if (!reu) {
            fprintf(stderr, "emu6502: out of memory for REU\n");
            return -1;
        }
    }
    return 0;
}

static uint16_t pc;
static uint8_t a, x, y, sp, p;

/* --- REU ------------------------------------------------------------------ */
static uint8_t reu_read(uint8_t reg) {
    switch (reg) {
    case 0x00: {
        uint8_t s = reu_status;
        reu_status = 0; /* reading status clears bits 5-7 */
        return s;
    }
    default:
        return reu_regs[reg];
    }
}

/* REU DMA.  The length register is the byte count (0 = 65536); $DF0A bit 7
 * fixes the C64 address and bit 6 the REU address.  When the block ends the
 * address registers KEEP the advanced values (one past the last byte) and
 * the length register reads 1, so a second command without rewriting
 * $DF02-$DF08 continues where the first stopped - the real-hardware trap
 * that broke the client's STASH-then-FETCH probe.  Command bit 5 ($20,
 * autoload: $B0/$B1) reloads $DF02-$DF08 from the values last written. */
static void reu_dma(int stash) {
    uint32_t len = (uint32_t)reu_regs[0x07] | ((uint32_t)reu_regs[0x08] << 8);
    if (len == 0)
        len = 65536;
    uint16_t c64 = (uint16_t)reu_regs[0x02] | ((uint16_t)reu_regs[0x03] << 8);
    uint32_t ra = (uint32_t)reu_regs[0x04] | ((uint32_t)reu_regs[0x05] << 8) |
                  ((uint32_t)reu_regs[0x06] << 16);
    int fix_c64 = (reu_regs[0x0A] & 0x80) != 0;
    int fix_reu = (reu_regs[0x0A] & 0x40) != 0;
    if (reu_alloc() != 0)
        exit(3);
    uint32_t rmask = (uint32_t)reu_banks * 65536u - 1u;
    for (uint32_t i = 0; i < len; i++) {
        uint16_t c = fix_c64 ? c64 : (uint16_t)(c64 + i);
        uint32_t r = (fix_reu ? (ra & 0xFFFFFF) : ((ra + i) & 0xFFFFFF)) & rmask;
        if (stash)
            reu[r] = mem[c];
        else
            mem[c] = reu[r];
    }
    reu_status = 0x50; /* END OF BLOCK + SIZE (REU >= 256 KB) */
    if (reu_regs[0x01] & 0x20) { /* autoload: restore the written values */
        for (int r = 0x02; r <= 0x08; r++)
            reu_regs[r] = reu_shadow[r];
    } else {
        if (!fix_c64) {
            uint16_t e = (uint16_t)(c64 + len);
            reu_regs[0x02] = (uint8_t)(e & 0xFF);
            reu_regs[0x03] = (uint8_t)(e >> 8);
        }
        if (!fix_reu) {
            uint32_t e = (ra + len) & 0xFFFFFF;
            reu_regs[0x04] = (uint8_t)(e & 0xFF);
            reu_regs[0x05] = (uint8_t)((e >> 8) & 0xFF);
            reu_regs[0x06] = (uint8_t)((e >> 16) & 0xFF);
        }
        reu_regs[0x07] = 1; /* byte counter left at 1 */
        reu_regs[0x08] = 0;
    }
}

static void reu_write(uint8_t reg, uint8_t v) {
    reu_regs[reg] = v;
    if (reg >= 0x02 && reg <= 0x08)
        reu_shadow[reg] = v; /* a write sets the reload copy too */
    if (reg == 0x01) {
        if (v & 0x80) {
            uint8_t op = v & 0x1F;
            if (op == 0x10) /* STASH ($90, $B0) */
                reu_dma(1);
            else if (op == 0x11) /* FETCH ($91, $B1) */
                reu_dma(0);
            /* other ops are not used by the libraries */
        }
    }
}

/* --- mock C64 Ultimate Command Interface ($DF1C-$DF1F) ------------------- */
static int uci_on;      /* --uci */
static int uci_fd = -1; /* mock Network target TCP socket */
static uint8_t uci_cmd[1024];
static int uci_cmd_len;
static uint8_t uci_resp[1024];
static int uci_resp_len, uci_resp_pos;
static char uci_stat[128];
static int uci_stat_len, uci_stat_pos;
static int uci_reply_valid, uci_error;
static uint8_t uci_palette[48]; /* default C64 palette (Pepto-ish) */
static int uci_debug;
static int uci_trace_resp;
static uint8_t rand_hex[4096];
static int rand_hex_len, rand_hex_pos;
static uint16_t watch_addr;
static uint16_t watch_len;
static int watch_hits;
static uint64_t insns;
static long trace_from, trace_n; /* --trace / ctl trace window */
static const uint8_t uci_palette_default[48] = {
    0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x88, 0x39, 0x32, 0x67, 0xB6, 0x6F,
    0x8B, 0x3F, 0x96, 0x55, 0xA0, 0x49, 0x40, 0x38, 0x79, 0xB8, 0xC7, 0x6F,
    0x8B, 0x54, 0x29, 0x57, 0x42, 0x00, 0xB8, 0x69, 0x62, 0x50, 0x50, 0x50,
    0x78, 0x78, 0x78, 0x9F, 0x9F, 0x9F, 0x94, 0xE0, 0x89, 0x78, 0x69, 0x64,
};

static void uci_set_stat(const char *s) {
    uci_stat_len = (int)strlen(s);
    if (uci_stat_len > (int)sizeof(uci_stat)) uci_stat_len = (int)sizeof(uci_stat);
    memcpy(uci_stat, s, (size_t)uci_stat_len);
    uci_stat_pos = 0;
}

static void uci_clear_queues(void) {
    uci_resp_len = uci_resp_pos = 0;
    uci_stat_len = uci_stat_pos = 0;
    uci_reply_valid = 0;
}

static uint8_t uci_status_reg(void) {
    uint8_t st = 0;
    if (uci_reply_valid) st |= 0x20;
    if (uci_resp_pos < uci_resp_len) st |= 0x80;
    if (uci_stat_pos < uci_stat_len) st |= 0x40;
    if (uci_error) st |= 0x08;
    return st;
}

static void uci_open_tcp(unsigned port, const char *host) {
    char pstr[16];
    struct addrinfo hints, *res = NULL;
    snprintf(pstr, sizeof(pstr), "%u", port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
        uci_set_stat("81,NAME RESOLUTION FAILED");
        return;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        uci_set_stat("84,CONNECTION FAILED");
        return;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    if (uci_fd >= 0) close(uci_fd);
    uci_fd = fd;
    if (uci_debug)
        fprintf(stderr, "uci: open_tcp %s:%u -> fd=%d t=%ld\n", host, port, fd, (long)time(NULL));
    uci_resp[uci_resp_len++] = 1; /* socket handle */
    uci_set_stat("00,OK");
}

static void uci_read_tcp(unsigned want) {
    if (want > 512) want = 512;
    if (want > sizeof(uci_resp) - 2) want = sizeof(uci_resp) - 2;
    if (uci_fd < 0) {
        uci_set_stat("01,CONNECTION CLOSED BY HOST");
        return;
    }
    ssize_t n = recv(uci_fd, uci_resp + 2, want, 0);
    if (uci_debug) {
        static int dbg_cnt;
        if (n > 0 || dbg_cnt < 3) {
            struct sockaddr_storage ss, ls;
            socklen_t sl = sizeof(ss), ll = sizeof(ls);
            char hbuf[64] = "?", pbuf[16] = "?", lh[64] = "?", lp[16] = "?";
            if (getpeername(uci_fd, (struct sockaddr *)&ss, &sl) == 0)
                getnameinfo((struct sockaddr *)&ss, sl, hbuf, sizeof(hbuf),
                            pbuf, sizeof(pbuf), NI_NUMERICHOST | NI_NUMERICSERV);
            if (getsockname(uci_fd, (struct sockaddr *)&ls, &ll) == 0)
                getnameinfo((struct sockaddr *)&ls, ll, lh, sizeof(lh),
                            lp, sizeof(lp), NI_NUMERICHOST | NI_NUMERICSERV);
            fprintf(stderr, "uci: recv fd=%d local=%s:%s peer=%s:%s want=%u -> %zd errno=%d t=%ld.%03ld\n",
                    uci_fd, lh, lp, hbuf, pbuf, want, n, errno,
                    (long)time(NULL), (long)((clock() % CLOCKS_PER_SEC) * 1000 / CLOCKS_PER_SEC));
        }
        if (n <= 0) dbg_cnt++;
        if (dbg_cnt == 1 || dbg_cnt == 200000) {
            int avail = -1;
            if (ioctl(uci_fd, FIONREAD, &avail) == 0)
                fprintf(stderr, "uci: recv dbg_cnt=%d FIONREAD=%d\n", dbg_cnt, avail);
        }
    }
    if (n > 0) {
        uci_resp[0] = (uint8_t)(n & 0xFF);
        uci_resp[1] = (uint8_t)((n >> 8) & 0xFF);
        uci_resp_len = (int)n + 2;
        uci_set_stat("00,OK");
    } else if (n == 0) {
        close(uci_fd);
        uci_fd = -1;
        uci_set_stat("01,CONNECTION CLOSED BY HOST");
    } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        uci_set_stat("02,NO DATA");
    } else {
        uci_set_stat("84,CONNECTION FAILED");
    }
}

static void uci_write_tcp(const uint8_t *data, int len) {
    int sent = 0;
    if (uci_fd >= 0) {
        while (sent < len) {
            ssize_t n = send(uci_fd, data + sent, (size_t)(len - sent), 0);
            if (n > 0) { sent += (int)n; continue; }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                fd_set wf;
                FD_ZERO(&wf);
                FD_SET(uci_fd, &wf);
                struct timeval tv = {5, 0};
                if (select(uci_fd + 1, NULL, &wf, NULL, &tv) <= 0) break;
                continue;
            }
            break;
        }
    }
    uci_resp[0] = (uint8_t)(sent & 0xFF);
    uci_resp[1] = (uint8_t)((sent >> 8) & 0xFF);
    uci_resp_len = 2;
    uci_set_stat(sent == len ? "00,OK" : "84,CONNECTION FAILED");
}

/* uci_push: execute the command bytes collected at $DF1D. */
static void uci_push(void) {
    uint8_t *c = uci_cmd;
    int n = uci_cmd_len;
    uci_cmd_len = 0;
    if (uci_reply_valid || uci_resp_pos < uci_resp_len || uci_stat_pos < uci_stat_len) {
        uci_error = 1;
        return;
    }
    uci_resp_len = uci_resp_pos = 0;
    uci_stat_len = uci_stat_pos = 0;
    uci_set_stat("21,UNKNOWN COMMAND");
    if (n >= 2 && c[0] == 0x03) { /* Network target */
        switch (c[1]) {
        case 0x07: { /* OPEN_TCP <port_lo> <port_hi> <host> $00 */
            if (n < 5) { uci_set_stat("81,INVALID PARAMS"); break; }
            unsigned port = (unsigned)c[2] | ((unsigned)c[3] << 8);
            char host[256];
            int hl = 0;
            for (int i = 4; i < n && c[i] && hl < (int)sizeof(host) - 1; i++)
                host[hl++] = (char)c[i];
            host[hl] = 0;
            uci_open_tcp(port, host);
            break;
        }
        case 0x09: /* CLOSE_SOCKET <handle> */
            if (uci_fd >= 0) { close(uci_fd); uci_fd = -1; }
            uci_set_stat("00,OK");
            break;
        case 0x10: { /* READ_SOCKET <handle> <len_lo> <len_hi> */
            if (n < 5) { uci_set_stat("81,INVALID PARAMS"); break; }
            uci_read_tcp((unsigned)c[3] | ((unsigned)c[4] << 8));
            break;
        }
        case 0x11: /* WRITE_SOCKET <handle> <bytes...> */
            if (n < 3) { uci_set_stat("81,INVALID PARAMS"); break; }
            uci_write_tcp(c + 3, n - 3);
            break;
        case 0x20: { /* GET_RANDOM <len_lo> <len_hi> */
            if (n < 4) { uci_set_stat("81,INVALID PARAMS"); break; }
            unsigned len = (unsigned)c[2] | ((unsigned)c[3] << 8);
            if (len > sizeof(uci_resp)) { uci_set_stat("81,INVALID PARAMS"); break; }
            if (rand_hex_len > 0) {
                /* deterministic test bytes (EMU_RAND_HEX), consumed in order */
                for (unsigned i = 0; i < len; i++) {
                    uci_resp[i] = rand_hex[rand_hex_pos % rand_hex_len];
                    rand_hex_pos++;
                }
            } else {
                for (unsigned i = 0; i < len; i++) uci_resp[i] = (uint8_t)(rand() & 0xFF);
            }
            uci_resp_len = (int)len;
            uci_set_stat("00,OK");
            break;
        }
        default:
            break;
        }
    } else if (n >= 2 && c[0] == 0x04) { /* Control target */
        switch (c[1]) {
        case 0x51: /* GET_PALETTE */
            memcpy(uci_resp, uci_palette, 48);
            uci_resp_len = 48;
            uci_set_stat("00,OK");
            break;
        case 0x53: /* SET_PALETTE_COLOR <idx> <r> <g> <b> */
            if (n >= 6 && c[2] < 16) {
                uci_palette[c[2] * 3 + 0] = c[3];
                uci_palette[c[2] * 3 + 1] = c[4];
                uci_palette[c[2] * 3 + 2] = c[5];
                uci_set_stat("00,OK");
            } else {
                uci_set_stat("81,INVALID PARAMS");
            }
            break;
        case 0x54: /* RESET_PALETTE */
            memcpy(uci_palette, uci_palette_default, 48);
            uci_set_stat("00,OK");
            break;
        default:
            break;
        }
    }
    uci_reply_valid = 1;
    if (uci_trace_resp && uci_resp_len >= uci_trace_resp && trace_n == 0) {
        trace_from = (long)insns + 1;
        trace_n = trace_from + 60000;
        fprintf(stderr, "uci: trace triggered at insns=%llu resp=%d\n",
                (unsigned long long)insns, uci_resp_len);
    }
    if (uci_debug) {
        fprintf(stderr, "uci: cmd %02X %02X n=%d -> resp=%d status=\"%.*s\"\n",
                n > 0 ? c[0] : 0, n > 1 ? c[1] : 0, n, uci_resp_len,
                uci_stat_len, uci_stat);
    }
}

static uint8_t uci_read_reg(uint16_t addr) {
    switch (addr) {
    case 0xDF1C: return uci_status_reg();
    case 0xDF1D: return uci_on ? 0xC9 : 0xFF;
    case 0xDF1E: return uci_resp_pos < uci_resp_len ? uci_resp[uci_resp_pos++] : 0xFF;
    case 0xDF1F: return uci_stat_pos < uci_stat_len ? (uint8_t)uci_stat[uci_stat_pos++] : 0xFF;
    }
    return 0xFF;
}

static void uci_write_reg(uint16_t addr, uint8_t v) {
    if (addr == 0xDF1D) {
        if (uci_cmd_len < (int)sizeof(uci_cmd)) uci_cmd[uci_cmd_len++] = v;
        return;
    }
    if (addr == 0xDF1C) {
        if (v & 0x08) uci_error = 0;          /* CLR_ERR */
        if (v & 0x04) {                       /* ABORT */
            uci_cmd_len = 0;
            uci_clear_queues();
            uci_error = 0;
        }
        if (v & 0x02) {                       /* DATA_ACC */
            uci_cmd_len = 0;
            uci_clear_queues();
        }
        if (v & 0x01) uci_push();             /* PUSH_CMD */
    }
}

/* --- CIA1 keyboard matrix ($DC00/$DC01) ----------------------------------- */
static uint8_t kbd_matrix[8]; /* per column: bit r = key (col,row r) down */
static int ctl_on;            /* --ctl */

/* --- VIC-II ($D000-$D02E) + CIA2 port A ($DD00 VIC bank bits) -------------- */
static uint8_t vic[0x30];
static uint8_t vic_dd00;

/* CPU port ($01) latch: the PLA bank select.  Bit 0 = LORAM, bit 1 = HIRAM,
 * bit 2 = CHAREN.  Only the $D000-$DFFF effect is modelled: LORAM=HIRAM=0
 * makes the I/O area plain RAM (CHAREN is ignored in that case - the bug
 * that hid every VIC/CIA/REU/UCI register on real hardware); otherwise
 * CHAREN=1 selects I/O and CHAREN=0 the character ROM (no ROM image here,
 * so that reads RAM). */
static uint8_t cpu_port;

static inline int io_visible(void) {
    if ((cpu_port & 3) == 0)
        return 0; /* LORAM=HIRAM=0: all RAM, no I/O */
    return (cpu_port & 4) != 0; /* CHAREN: 1 = I/O, 0 = char ROM */
}
static uint8_t charrom[4096];
static int vic_charrom;

/* pending press/release events (tap/type)
 *
 * A `type` line schedules one key at a time: press at press_at, release at
 * release_at.  Pressing everything at once (the old behaviour) made the
 * whole string appear in the matrix at the same scan - the client saw every
 * key as newly pressed simultaneously, in matrix order, with LSHIFT down. */
struct keyev { uint8_t col, bit, pressed; uint64_t press_at, release_at; };
static struct keyev keyev[256];
static int nkeyev;

static void kbd_press(unsigned col, unsigned bit) {
    if (col < 8 && bit < 8) kbd_matrix[col] |= (uint8_t)(1u << bit);
}
static void kbd_release(unsigned col, unsigned bit) {
    if (col < 8 && bit < 8) kbd_matrix[col] &= (uint8_t)~(1u << bit);
}
static void kbd_schedule(unsigned col, unsigned bit, uint64_t press_at, uint64_t release_at) {
    if (nkeyev < (int)(sizeof(keyev) / sizeof(keyev[0]))) {
        keyev[nkeyev].col = (uint8_t)col;
        keyev[nkeyev].bit = (uint8_t)bit;
        keyev[nkeyev].pressed = 0;
        keyev[nkeyev].press_at = press_at;
        keyev[nkeyev].release_at = release_at;
        nkeyev++;
    }
}

static uint8_t kbd_read_dc01(void) {
    uint8_t sel = mem[0xDC00]; /* last value written to port A */
    uint8_t v = 0xFF;
    for (int c = 0; c < 8; c++)
        if (!(sel & (1u << c))) v &= (uint8_t)~kbd_matrix[c];
    return v;
}

/* C64 character matrix as seen by src/keyboard.s */
static const char kbd_lo[64] = {
    0, '\r', 0, 0, 0, 0, 0, 0,
    '3', 'w', 'a', '4', 'z', 's', 'e', 0,
    '5', 'r', 'd', '6', 'c', 'f', 't', 'x',
    '7', 'y', 'g', '8', 'b', 'h', 'u', 'v',
    '9', 'i', 'j', '0', 'm', 'k', 'o', 'n',
    '+', 'p', 'l', '-', '.', ':', '@', ',',
    '\\', '*', ';', 0, 0, '=', '^', '/',
    '1', '`', 0, '2', ' ', 0, 'q', 0,
};
static const char kbd_hi[64] = {
    0, '\r', 0, 0, 0, 0, 0, 0,
    '#', 'W', 'A', '$', 'Z', 'S', 'E', 0,
    '%', 'R', 'D', '^', 'C', 'F', 'T', 'X',
    '&', 'Y', 'G', '*', 'B', 'H', 'U', 'V',
    '(', 'I', 'J', ')', 'M', 'K', 'O', 'N',
    '+', 'P', 'L', '_', '>', '[', '@', '<',
    '|', '*', ']', 0, 0, '+', '~', '?',
    '!', '~', 0, '@', ' ', 0, 'Q', 0,
};

/* name_key: resolve a key name; returns 0 on success */
static int name_key(const char *s, int *col, int *bit) {
    if (s[0] && !s[1]) {
        char c = s[0];
        for (int i = 0; i < 64; i++)
            if (kbd_lo[i] && kbd_lo[i] == c) { *col = i / 8; *bit = i % 8; return 0; }
        for (int i = 0; i < 64; i++)
            if (kbd_hi[i] && kbd_hi[i] == c) { *col = i / 8; *bit = i % 8; return 0; }
    }
    if (!strcmp(s, "return") || !strcmp(s, "enter")) { *col = 0; *bit = 1; return 0; }
    if (!strcmp(s, "space")) { *col = 7; *bit = 4; return 0; }
    if (!strcmp(s, "del") || !strcmp(s, "delete")) { *col = 0; *bit = 0; return 0; }
    if (!strcmp(s, "lshift")) { *col = 1; *bit = 7; return 0; }
    if (!strcmp(s, "rshift")) { *col = 6; *bit = 4; return 0; }
    if (!strcmp(s, "ctrl")) { *col = 7; *bit = 2; return 0; }
    if (!strcmp(s, "c=")) { *col = 7; *bit = 5; return 0; }
    if (!strcmp(s, "runstop") || !strcmp(s, "esc")) { *col = 7; *bit = 7; return 0; }
    if (!strcmp(s, "home")) { *col = 6; *bit = 3; return 0; }
    if (!strcmp(s, "up")) { *col = 0; *bit = 7; return 0; }
    if (!strcmp(s, "down")) { *col = 0; *bit = 7; return 0; }
    if (!strcmp(s, "left")) { *col = 0; *bit = 2; return 0; }
    if (!strcmp(s, "right")) { *col = 0; *bit = 2; return 0; }
    if (!strcmp(s, "f1")) { *col = 0; *bit = 4; return 0; }
    if (!strcmp(s, "f3")) { *col = 0; *bit = 5; return 0; }
    if (!strcmp(s, "f5")) { *col = 0; *bit = 6; return 0; }
    if (!strcmp(s, "f7")) { *col = 0; *bit = 3; return 0; }
    return -1;
}

/* char_key: printable ASCII char -> (col, bit, shift) */
static int char_key(unsigned char c, int *col, int *bit, int *shift) {
    for (int i = 0; i < 64; i++)
        if (kbd_lo[i] && (unsigned char)kbd_lo[i] == c) { *col = i / 8; *bit = i % 8; *shift = 0; return 0; }
    for (int i = 0; i < 64; i++)
        if (kbd_hi[i] && (unsigned char)kbd_hi[i] == c) { *col = i / 8; *bit = i % 8; *shift = 1; return 0; }
    return -1;
}

/* --- CIA1 TOD clock ($DC08-$DC0B) ----------------------------------------- */
#define TOD_PERIOD 100000ULL /* instructions per tenth of a second */
static uint64_t tod_last_insn;
static unsigned tod_ticks; /* tenths since midnight */
/* EMU_TOD_REAL=1: advance the TOD with wall-clock time instead of emulated
 * (instruction) time.  The C64's TOD is a real-time clock, so layers that mix
 * the emulated 6502 with real external peers (e.g. a real sshd whose reply
 * latency is wall time, not emulated time) run with this set: 60 s of TOD
 * then really is 60 s, as on the hardware.  Default stays instruction-based
 * so the all-emulated tests remain fast and deterministic. */
static int tod_real;
static double tod_wall_t0;

static double tod_wall(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void tod_update(uint64_t insns) {
    if (tod_real) {
        unsigned n = (unsigned)((tod_wall() - tod_wall_t0) * 10.0);
        if (n) tod_ticks = n % (24U * 3600U * 10U);
        return;
    }
    if (insns >= tod_last_insn + TOD_PERIOD) {
        unsigned n = (unsigned)((insns - tod_last_insn) / TOD_PERIOD);
        tod_last_insn += (uint64_t)n * TOD_PERIOD;
        tod_ticks = (tod_ticks + n) % (24U * 3600U * 10U);
    }
}

static uint8_t to_bcd(unsigned v) { return (uint8_t)(((v / 10) << 4) | (v % 10)); }

static uint8_t tod_read(uint16_t addr) {
    unsigned t = tod_ticks;
    unsigned sec = t / 10, tenths = t % 10;
    unsigned hour = sec / 3600, min = (sec / 60) % 60;
    sec %= 60;
    switch (addr) {
    case 0xDC08: return (uint8_t)(tenths & 0x0F);
    case 0xDC09: return to_bcd(sec);
    case 0xDC0A: return to_bcd(min);
    case 0xDC0B: return (uint8_t)(to_bcd(hour) & 0x9F);
    }
    return 0;
}

/* --- bus ------------------------------------------------------------------ */
static inline uint8_t rd(uint16_t addr) {
    if (addr == 0x0001)
        return cpu_port; /* CPU port: the latch value reads back */
    if (addr >= 0xD000 && addr <= 0xDFFF && !io_visible())
        return mem[addr]; /* banked out: I/O area is RAM */
    if (!turbo_on && addr == 0xD031)
        return 0xFF; /* $D031 is not decoded unless a registers mode is set */
    if (addr >= 0xDF00 && addr <= 0xDF0F)
        return reu_on ? reu_read((uint8_t)(addr - 0xDF00)) : 0xFF; /* open bus */
    if (addr >= 0xDF1C && addr <= 0xDF1F)
        return uci_on ? uci_read_reg(addr) : mem[addr];
    if (addr == 0xDC01)
        return kbd_read_dc01();
    if (addr >= 0xDC08 && addr <= 0xDC0B)
        return tod_read(addr);
    if (addr >= 0xD000 && addr <= 0xD02E) {
        if (addr == 0xD011) /* raster MSB in bit 7, latch bits below */
            return (uint8_t)((vic[0x11] & 0x7F) | (((insns >> 9) & 1) << 7));
        if (addr == 0xD012)
            return (uint8_t)((insns >> 1) & 0xFF);
        return vic[addr - 0xD000];
    }
    if (addr == 0xDD00)
        return vic_dd00;
    return mem[addr];
}

static inline void wr(uint16_t addr, uint8_t v) {
    if (addr == 0x0001)
        cpu_port = v; /* CPU port latch: PLA banking */
    int io = addr >= 0xD000 && addr <= 0xDFFF && io_visible();
    if (io) {
        if (!turbo_on && addr == 0xD031)
            return; /* ignored: Turbo Control is Off/Manual */
        if (addr >= 0xDF00 && addr <= 0xDF0F) {
            if (reu_on)
                reu_write((uint8_t)(addr - 0xDF00), v);
            return;
        }
        if (uci_on && addr >= 0xDF1C && addr <= 0xDF1F) {
            uci_write_reg(addr, v);
            return;
        }
    }
    mem[addr] = v;
    if (io && addr >= 0xD000 && addr <= 0xD02E)
        vic[addr - 0xD000] = v;
    if (io && addr == 0xDD00)
        vic_dd00 = v;
    if (watch_len && addr >= watch_addr && addr < watch_addr + watch_len &&
        watch_hits < 2000) {
        watch_hits++;
        fprintf(stderr, "watch: insn=%llu pc=$%04X wrote $%02X to $%04X\n",
                (unsigned long long)insns, pc, v, addr);
    }
    if (addr == 0xDFFF)
        halted = 1;
}

static inline void push(uint8_t v) { mem[0x100 | sp--] = v; }
static inline uint8_t pop(void) { return mem[0x100 | ++sp]; }

static inline void nz(uint8_t v) {
    p = (uint8_t)((p & ~(FLAG_Z | FLAG_N)) | (v == 0 ? FLAG_Z : 0) | (v & 0x80));
}

static void adc(uint8_t v) {
    uint8_t c = p & FLAG_C;
    if (p & FLAG_D) {
        int lo = (a & 0x0F) + (v & 0x0F) + c;
        int hi = (a >> 4) + (v >> 4);
        if (lo > 9) { lo += 6; hi++; }
        int bin = a + v + c;
        uint8_t r = (uint8_t)bin;
        uint8_t vf = (uint8_t)((~(a ^ v) & (a ^ r) & 0x80) ? FLAG_V : 0);
        if (hi > 9) hi += 6;
        uint8_t res = (uint8_t)(((hi & 0x0F) << 4) | (lo & 0x0F));
        p = (uint8_t)((p & ~(FLAG_C | FLAG_V | FLAG_Z | FLAG_N)) |
                      (hi > 15 ? FLAG_C : 0) | vf);
        a = res;
        nz(a);
    } else {
        int s = a + v + c;
        uint8_t r = (uint8_t)s;
        p &= ~(FLAG_C | FLAG_V);
        if (s > 0xFF) p |= FLAG_C;
        if (~(a ^ v) & (a ^ r) & 0x80) p |= FLAG_V;
        a = r;
        nz(a);
    }
}

static void sbc(uint8_t v) {
    uint8_t c = p & FLAG_C;
    int bin = a - v - (1 - c);
    uint8_t r = (uint8_t)bin;
    uint8_t vf = (uint8_t)(((a ^ v) & (a ^ r) & 0x80) ? FLAG_V : 0);
    if (p & FLAG_D) {
        int lo = (a & 0x0F) - (v & 0x0F) - (1 - c);
        int hi = (a >> 4) - (v >> 4);
        if (lo < 0) { lo -= 6; hi--; }
        if (hi < 0) hi -= 6;
        uint8_t res = (uint8_t)(((hi & 0x0F) << 4) | (lo & 0x0F));
        p = (uint8_t)((p & ~(FLAG_C | FLAG_V | FLAG_Z | FLAG_N)) |
                      (bin >= 0 ? FLAG_C : 0) | vf);
        a = res;
        nz(a);
    } else {
        p &= ~(FLAG_C | FLAG_V);
        if (bin >= 0) p |= FLAG_C;
        p |= vf;
        a = r;
        nz(a);
    }
}

static inline void cmp(uint8_t reg, uint8_t v) {
    int d = reg - v;
    p = (uint8_t)((p & ~(FLAG_C | FLAG_Z | FLAG_N)) |
                  (reg >= v ? FLAG_C : 0));
    nz((uint8_t)d);
}

static inline uint8_t asl(uint8_t v) {
    p = (uint8_t)((p & ~FLAG_C) | (v & 0x80 ? FLAG_C : 0));
    v <<= 1;
    nz(v);
    return v;
}
static inline uint8_t lsr(uint8_t v) {
    p = (uint8_t)((p & ~FLAG_C) | (v & 0x01 ? FLAG_C : 0));
    v >>= 1;
    nz(v);
    return v;
}
static inline uint8_t rol(uint8_t v) {
    uint8_t c = p & FLAG_C;
    p = (uint8_t)((p & ~FLAG_C) | (v & 0x80 ? FLAG_C : 0));
    v = (uint8_t)((v << 1) | c);
    nz(v);
    return v;
}
static inline uint8_t ror(uint8_t v) {
    uint8_t c = p & FLAG_C;
    p = (uint8_t)((p & ~FLAG_C) | (v & 0x01 ? FLAG_C : 0));
    v = (uint8_t)((v >> 1) | (c ? 0x80 : 0));
    nz(v);
    return v;
}

static inline uint8_t fetch8(void) { return rd(pc++); }
static inline uint16_t fetch16(void) {
    uint16_t lo = fetch8();
    uint16_t hi = fetch8();
    return (uint16_t)(lo | (hi << 8));
}

static void branch(int cond) {
    int8_t off = (int8_t)fetch8();
    if (cond)
        pc = (uint16_t)(pc + off);
}

static uint16_t addr_zp(void) { return fetch8(); }
static uint16_t addr_zpx(void) { return (uint8_t)(fetch8() + x); }
static uint16_t addr_zpy(void) { return (uint8_t)(fetch8() + y); }
static uint16_t addr_abs(void) { return fetch16(); }
static uint16_t addr_absx(void) { return (uint16_t)(fetch16() + x); }
static uint16_t addr_absy(void) { return (uint16_t)(fetch16() + y); }
static uint16_t addr_indx(void) {
    uint8_t zp = (uint8_t)(fetch8() + x);
    return (uint16_t)(mem[zp] | (mem[(uint8_t)(zp + 1)] << 8));
}
static uint16_t addr_indy(void) {
    uint8_t zp = fetch8();
    uint16_t base = (uint16_t)(mem[zp] | (mem[(uint8_t)(zp + 1)] << 8));
    return (uint16_t)(base + y);
}

static void step(void) {
    uint8_t op = fetch8();
    uint16_t ad;
    uint8_t v;

    switch (op) {
    /* --- loads --- */
    case 0xA9: a = fetch8(); nz(a); break;
    case 0xA5: a = rd(addr_zp()); nz(a); break;
    case 0xB5: a = rd(addr_zpx()); nz(a); break;
    case 0xAD: a = rd(addr_abs()); nz(a); break;
    case 0xBD: a = rd(addr_absx()); nz(a); break;
    case 0xB9: a = rd(addr_absy()); nz(a); break;
    case 0xA1: a = rd(addr_indx()); nz(a); break;
    case 0xB1: a = rd(addr_indy()); nz(a); break;

    case 0xA2: x = fetch8(); nz(x); break;
    case 0xA6: x = rd(addr_zp()); nz(x); break;
    case 0xB6: x = rd(addr_zpy()); nz(x); break;
    case 0xAE: x = rd(addr_abs()); nz(x); break;
    case 0xBE: x = rd(addr_absy()); nz(x); break;

    case 0xA0: y = fetch8(); nz(y); break;
    case 0xA4: y = rd(addr_zp()); nz(y); break;
    case 0xB4: y = rd(addr_zpx()); nz(y); break;
    case 0xAC: y = rd(addr_abs()); nz(y); break;
    case 0xBC: y = rd(addr_absx()); nz(y); break;

    /* --- stores --- */
    case 0x85: wr(addr_zp(), a); break;
    case 0x95: wr(addr_zpx(), a); break;
    case 0x8D: wr(addr_abs(), a); break;
    case 0x9D: wr(addr_absx(), a); break;
    case 0x99: wr(addr_absy(), a); break;
    case 0x81: wr(addr_indx(), a); break;
    case 0x91: wr(addr_indy(), a); break;

    case 0x86: wr(addr_zp(), x); break;
    case 0x96: wr(addr_zpy(), x); break;
    case 0x8E: wr(addr_abs(), x); break;

    case 0x84: wr(addr_zp(), y); break;
    case 0x94: wr(addr_zpx(), y); break;
    case 0x8C: wr(addr_abs(), y); break;

    /* --- transfers --- */
    case 0xAA: x = a; nz(x); break;
    case 0x8A: a = x; nz(a); break;
    case 0xA8: y = a; nz(y); break;
    case 0x98: a = y; nz(a); break;
    case 0xBA: x = sp; nz(x); break;
    case 0x9A: sp = x; break;

    /* --- stack --- */
    case 0x48: push(a); break;
    case 0x68: a = pop(); nz(a); break;
    case 0x08: push((uint8_t)(p | FLAG_B | FLAG_U)); break;
    case 0x28: p = (uint8_t)((pop() & ~FLAG_B) | FLAG_U); break;

    /* --- logic --- */
    case 0x29: a &= fetch8(); nz(a); break;
    case 0x25: a &= rd(addr_zp()); nz(a); break;
    case 0x35: a &= rd(addr_zpx()); nz(a); break;
    case 0x2D: a &= rd(addr_abs()); nz(a); break;
    case 0x3D: a &= rd(addr_absx()); nz(a); break;
    case 0x39: a &= rd(addr_absy()); nz(a); break;
    case 0x21: a &= rd(addr_indx()); nz(a); break;
    case 0x31: a &= rd(addr_indy()); nz(a); break;

    case 0x09: a |= fetch8(); nz(a); break;
    case 0x05: a |= rd(addr_zp()); nz(a); break;
    case 0x15: a |= rd(addr_zpx()); nz(a); break;
    case 0x0D: a |= rd(addr_abs()); nz(a); break;
    case 0x1D: a |= rd(addr_absx()); nz(a); break;
    case 0x19: a |= rd(addr_absy()); nz(a); break;
    case 0x01: a |= rd(addr_indx()); nz(a); break;
    case 0x11: a |= rd(addr_indy()); nz(a); break;

    case 0x49: a ^= fetch8(); nz(a); break;
    case 0x45: a ^= rd(addr_zp()); nz(a); break;
    case 0x55: a ^= rd(addr_zpx()); nz(a); break;
    case 0x4D: a ^= rd(addr_abs()); nz(a); break;
    case 0x5D: a ^= rd(addr_absx()); nz(a); break;
    case 0x59: a ^= rd(addr_absy()); nz(a); break;
    case 0x41: a ^= rd(addr_indx()); nz(a); break;
    case 0x51: a ^= rd(addr_indy()); nz(a); break;

    case 0x24: v = rd(addr_zp()); p = (uint8_t)((p & ~(FLAG_Z | FLAG_N | FLAG_V)) | ((a & v) == 0 ? FLAG_Z : 0) | (v & 0xC0)); break;
    case 0x2C: v = rd(addr_abs()); p = (uint8_t)((p & ~(FLAG_Z | FLAG_N | FLAG_V)) | ((a & v) == 0 ? FLAG_Z : 0) | (v & 0xC0)); break;

    /* --- arithmetic --- */
    case 0x69: adc(fetch8()); break;
    case 0x65: adc(rd(addr_zp())); break;
    case 0x75: adc(rd(addr_zpx())); break;
    case 0x6D: adc(rd(addr_abs())); break;
    case 0x7D: adc(rd(addr_absx())); break;
    case 0x79: adc(rd(addr_absy())); break;
    case 0x61: adc(rd(addr_indx())); break;
    case 0x71: adc(rd(addr_indy())); break;

    case 0xE9: case 0xEB: sbc(fetch8()); break;
    case 0xE5: sbc(rd(addr_zp())); break;
    case 0xF5: sbc(rd(addr_zpx())); break;
    case 0xED: sbc(rd(addr_abs())); break;
    case 0xFD: sbc(rd(addr_absx())); break;
    case 0xF9: sbc(rd(addr_absy())); break;
    case 0xE1: sbc(rd(addr_indx())); break;
    case 0xF1: sbc(rd(addr_indy())); break;

    case 0xC9: cmp(a, fetch8()); break;
    case 0xC5: cmp(a, rd(addr_zp())); break;
    case 0xD5: cmp(a, rd(addr_zpx())); break;
    case 0xCD: cmp(a, rd(addr_abs())); break;
    case 0xDD: cmp(a, rd(addr_absx())); break;
    case 0xD9: cmp(a, rd(addr_absy())); break;
    case 0xC1: cmp(a, rd(addr_indx())); break;
    case 0xD1: cmp(a, rd(addr_indy())); break;

    case 0xE0: cmp(x, fetch8()); break;
    case 0xE4: cmp(x, rd(addr_zp())); break;
    case 0xEC: cmp(x, rd(addr_abs())); break;

    case 0xC0: cmp(y, fetch8()); break;
    case 0xC4: cmp(y, rd(addr_zp())); break;
    case 0xCC: cmp(y, rd(addr_abs())); break;

    /* --- inc / dec --- */
    case 0xE6: ad = addr_zp(); v = (uint8_t)(rd(ad) + 1); wr(ad, v); nz(v); break;
    case 0xF6: ad = addr_zpx(); v = (uint8_t)(rd(ad) + 1); wr(ad, v); nz(v); break;
    case 0xEE: ad = addr_abs(); v = (uint8_t)(rd(ad) + 1); wr(ad, v); nz(v); break;
    case 0xFE: ad = addr_absx(); v = (uint8_t)(rd(ad) + 1); wr(ad, v); nz(v); break;
    case 0xC6: ad = addr_zp(); v = (uint8_t)(rd(ad) - 1); wr(ad, v); nz(v); break;
    case 0xD6: ad = addr_zpx(); v = (uint8_t)(rd(ad) - 1); wr(ad, v); nz(v); break;
    case 0xCE: ad = addr_abs(); v = (uint8_t)(rd(ad) - 1); wr(ad, v); nz(v); break;
    case 0xDE: ad = addr_absx(); v = (uint8_t)(rd(ad) - 1); wr(ad, v); nz(v); break;
    case 0xE8: x++; nz(x); break;
    case 0xC8: y++; nz(y); break;
    case 0xCA: x--; nz(x); break;
    case 0x88: y--; nz(y); break;

    /* --- shifts --- */
    case 0x0A: a = asl(a); break;
    case 0x06: ad = addr_zp(); wr(ad, asl(rd(ad))); break;
    case 0x16: ad = addr_zpx(); wr(ad, asl(rd(ad))); break;
    case 0x0E: ad = addr_abs(); wr(ad, asl(rd(ad))); break;
    case 0x1E: ad = addr_absx(); wr(ad, asl(rd(ad))); break;

    case 0x4A: a = lsr(a); break;
    case 0x46: ad = addr_zp(); wr(ad, lsr(rd(ad))); break;
    case 0x56: ad = addr_zpx(); wr(ad, lsr(rd(ad))); break;
    case 0x4E: ad = addr_abs(); wr(ad, lsr(rd(ad))); break;
    case 0x5E: ad = addr_absx(); wr(ad, lsr(rd(ad))); break;

    case 0x2A: a = rol(a); break;
    case 0x26: ad = addr_zp(); wr(ad, rol(rd(ad))); break;
    case 0x36: ad = addr_zpx(); wr(ad, rol(rd(ad))); break;
    case 0x2E: ad = addr_abs(); wr(ad, rol(rd(ad))); break;
    case 0x3E: ad = addr_absx(); wr(ad, rol(rd(ad))); break;

    case 0x6A: a = ror(a); break;
    case 0x66: ad = addr_zp(); wr(ad, ror(rd(ad))); break;
    case 0x76: ad = addr_zpx(); wr(ad, ror(rd(ad))); break;
    case 0x6E: ad = addr_abs(); wr(ad, ror(rd(ad))); break;
    case 0x7E: ad = addr_absx(); wr(ad, ror(rd(ad))); break;

    /* --- jumps / calls --- */
    case 0x4C: pc = fetch16(); break;
    case 0x6C: {
        ad = fetch16();
        uint16_t lo = rd(ad);
        uint16_t hi = rd((uint16_t)((ad & 0xFF00) | ((ad + 1) & 0x00FF)));
        pc = (uint16_t)(lo | (hi << 8));
        break;
    }
    case 0x20: {
        ad = fetch16();
        uint16_t ret = (uint16_t)(pc - 1);
        push((uint8_t)(ret >> 8));
        push((uint8_t)(ret & 0xFF));
        pc = ad;
        break;
    }
    case 0x60: {
        uint16_t lo = pop();
        uint16_t hi = pop();
        pc = (uint16_t)((lo | (hi << 8)) + 1);
        break;
    }
    case 0x40: {
        p = (uint8_t)((pop() & ~FLAG_B) | FLAG_U);
        uint16_t lo = pop();
        uint16_t hi = pop();
        pc = (uint16_t)(lo | (hi << 8));
        break;
    }
    case 0x00: { /* BRK */
        pc++;
        push((uint8_t)(pc >> 8));
        push((uint8_t)(pc & 0xFF));
        push((uint8_t)(p | FLAG_B | FLAG_U));
        p |= FLAG_I;
        pc = (uint16_t)(rd(0xFFFE) | (rd(0xFFFF) << 8));
        break;
    }

    /* --- branches --- */
    case 0x10: branch(!(p & FLAG_N)); break;
    case 0x30: branch(!!(p & FLAG_N)); break;
    case 0x50: branch(!(p & FLAG_V)); break;
    case 0x70: branch(!!(p & FLAG_V)); break;
    case 0x90: branch(!(p & FLAG_C)); break;
    case 0xB0: branch(!!(p & FLAG_C)); break;
    case 0xD0: branch(!(p & FLAG_Z)); break;
    case 0xF0: branch(!!(p & FLAG_Z)); break;

    /* --- flags --- */
    case 0x18: p &= ~FLAG_C; break;
    case 0x38: p |= FLAG_C; break;
    case 0x58: p &= ~FLAG_I; break;
    case 0x78: p |= FLAG_I; break;
    case 0xB8: p &= ~FLAG_V; break;
    case 0xD8: p &= ~FLAG_D; break;
    case 0xF8: p |= FLAG_D; break;

    case 0xEA: break; /* NOP */

    default:
        fprintf(stderr, "emu6502: illegal opcode $%02X at $%04X\n", op,
                (uint16_t)(pc - 1));
        halted = 1;
        break;
    }
    insns++;
}

/* --- stdin control interface (--ctl) --------------------------------------- */
static char ctl_line[1024];
static int ctl_line_len;
static int ctl_eof;
/* Hold time for tap/type, in instructions.  Must exceed one poll of the
 * client's session loop (one UCI READ_SOCKET transaction with its register
 * fences is ~50k instructions), otherwise a typed key can be released before
 * the client ever scans the matrix. */
 #define CTL_TAP_HOLD 400000ULL
/* Hold time for each key scheduled by `type`.  Kept below 4 TOD tenths (the
 * client's key-repeat delay) so a typed character is never auto-repeated. */
#define CTL_TYPE_HOLD 200000ULL

/* --- VIC-II picture renderer (`frame FILE`) --------------------------------
 * Renders the 320x200 display window exactly as a VIC-II reads it from the
 * current memory and registers, into a binary PPM using the UCI palette.
 * Colours are palette indices 0..15; the palette is the mock UCI palette so
 * the amber profile's SET_PALETTE_COLOR changes show up in the picture.
 */
static int vic_frame(const char *path) {
    uint8_t d011 = vic[0x11], d016 = vic[0x16], d018 = vic[0x18];
    int bmm = (d011 >> 5) & 1;   /* bitmap mode */
    int ecm = (d011 >> 6) & 1;   /* extended colour mode */
    int mcm = (d016 >> 4) & 1;   /* multicolour mode */
    int bank = (~vic_dd00) & 3;
    uint16_t base = (uint16_t)(bank * 0x4000);
    uint16_t matrix = (uint16_t)(base + ((d018 >> 4) & 0x0F) * 0x400);
    uint16_t bmp = (uint16_t)(base + ((d018 >> 3) & 1) * 0x2000);
    uint16_t chr = (uint16_t)(base + ((d018 >> 1) & 7) * 0x800);
    int romchars = (chr >= 0x1000 && chr < 0x2000 && vic_charrom &&
                    (bank == 0 || bank == 2));
    uint8_t bg[4];
    bg[0] = vic[0x21] & 0x0F;
    bg[1] = vic[0x22] & 0x0F;
    bg[2] = vic[0x23] & 0x0F;
    bg[3] = vic[0x24] & 0x0F;
    uint8_t fb[200][320];
    for (int r = 0; r < 25; r++) {
        for (int c = 0; c < 40; c++) {
            int cell = r * 40 + c;
            uint8_t sc = mem[(uint16_t)(matrix + cell) & 0xFFFF];
            uint8_t cram = mem[0xD800 + (cell & 0x3FF)] & 0x0F;
            for (int py = 0; py < 8; py++) {
                uint8_t bits = 0;
                uint8_t fg = 0, cellbg = 0;
                if (bmm) {
                    /* hires/multicolour bitmap: the VIC reuses its character
                     * fetch, so a cell is 8 consecutive bytes, one per pixel
                     * row: bitmap + row*320 + col*8 + py (char-major).  A
                     * 40-bytes-per-pixel-row layout scrambles every glyph on
                     * real hardware. */
                    bits = mem[(uint16_t)(bmp + r * 320 + c * 8 + py) & 0xFFFF];
                    fg = sc >> 4;
                    cellbg = sc & 0x0F;
                    if (mcm) {
                        for (int px = 0; px < 8; px += 2) {
                            int v = (bits >> (6 - px)) & 3;
                            uint8_t col;
                            if (v == 0) col = bg[0];
                            else if (v == 1) col = sc >> 4;
                            else if (v == 2) col = sc & 0x0F;
                            else col = cram;
                            fb[r * 8 + py][c * 8 + px] = col;
                            fb[r * 8 + py][c * 8 + px + 1] = col;
                        }
                    } else {
                        for (int px = 0; px < 8; px++)
                            fb[r * 8 + py][c * 8 + px] =
                                (bits & (0x80 >> px)) ? fg : cellbg;
                    }
                } else {
                    /* character modes */
                    uint8_t code = ecm ? (sc & 0x3F) : sc;
                    uint8_t ecbg = ecm ? bg[(sc >> 6) & 3] : bg[0];
                    if (romchars)
                        bits = charrom[(uint16_t)(chr - 0x1000 + code * 8 + py) & 0xFFF];
                    else
                        bits = mem[(uint16_t)(chr + code * 8 + py) & 0xFFFF];
                    if (mcm) {
                        for (int px = 0; px < 8; px += 2) {
                            int v = (bits >> (6 - px)) & 3;
                            uint8_t col;
                            if (ecm) col = ecbg;
                            else if (v == 0) col = bg[0];
                            else if (v == 1) col = bg[1];
                            else if (v == 2) col = bg[2];
                            else col = cram;
                            fb[r * 8 + py][c * 8 + px] = col;
                            fb[r * 8 + py][c * 8 + px + 1] = col;
                        }
                    } else {
                        for (int px = 0; px < 8; px++)
                            fb[r * 8 + py][c * 8 + px] =
                                (bits & (0x80 >> px)) ? cram : ecbg;
                    }
                }
            }
        }
    }
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    fprintf(f, "P6\n320 200\n255\n");
    for (int y = 0; y < 200; y++)
        for (int x = 0; x < 320; x++) {
            const uint8_t *p = &uci_palette[(fb[y][x] & 0x0F) * 3];
            fwrite(p, 1, 3, f);
        }
    fclose(f);
    if (rename(tmp, path) != 0) { remove(tmp); return -1; }
    return 0;
}

static int ctl_dump(const char *arg) {
    const char *c1 = strchr(arg, ':');
    const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
    if (!c1 || !c2) return -1;
    unsigned long addr = strtoul(arg, NULL, 0);
    char lbuf[32];
    size_t n = (size_t)(c2 - c1 - 1);
    if (n >= sizeof(lbuf)) return -1;
    memcpy(lbuf, c1 + 1, n);
    lbuf[n] = 0;
    unsigned long len = strtoul(lbuf, NULL, 0);
    if (addr > 0xFFFF || len > 0x10000 || addr + len > 0x10000) return -1;
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", c2 + 1);
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    fwrite(mem + addr, 1, (size_t)len, f);
    fclose(f);
    if (rename(tmp, c2 + 1) != 0) { remove(tmp); return -1; }
    return 0;
}

static void ctl_do_type(const char *text) {
    uint64_t t = insns;
    for (const char *p = text; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\\' && p[1] == 'n') { c = '\r'; p++; }
        else if (c == '\\' && p[1] == 't') { c = '\t'; p++; }
        else if (c == '\\' && p[1] == '\\') { c = '\\'; p++; }
        if (c == '\n' || c == '\r') c = '\r';
        int col, bit, sh;
        if (char_key(c, &col, &bit, &sh) != 0) {
            fprintf(stderr, "emu6502: ctl: no key for char 0x%02X\n", c);
            continue;
        }
        if (sh) {
            /* LSHIFT is pressed one poll interval (0x4000 instructions)
             * before the key and released after it: the client scans the
             * keyboard matrix one column at a time, so if both bits appeared
             * in the same poll a scan could read column 1 (LSHIFT) before the
             * press and column 7 (the key) after it, typing the unshifted
             * character.  With the shift already down a full poll earlier,
             * every scan that sees the key also sees the shift. */
            kbd_schedule(1, 7, t, t + CTL_TYPE_HOLD + 0x4001);
            kbd_schedule((unsigned)col, (unsigned)bit, t + 0x4001,
                         t + CTL_TYPE_HOLD + 0x4001);
        } else {
            kbd_schedule((unsigned)col, (unsigned)bit, t, t + CTL_TYPE_HOLD);
        }
        t += 2 * CTL_TYPE_HOLD;
    }
}

static void ctl_exec(char *line) {
    while (*line == ' ' || *line == '\t') line++;
    size_t l = strlen(line);
    while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ')) line[--l] = 0;
    if (!l) return;
    if (!strncmp(line, "tap ", 4)) {
        char key[32];
        unsigned long hold = CTL_TAP_HOLD;
        if (sscanf(line + 4, "%31s %lu", key, &hold) >= 1) {
            int col, bit;
            if (name_key(key, &col, &bit) == 0) {
                kbd_press((unsigned)col, (unsigned)bit);
                kbd_schedule((unsigned)col, (unsigned)bit, insns, insns + hold);
                if (nkeyev > 0) keyev[nkeyev - 1].pressed = 1;
            } else {
                fprintf(stderr, "emu6502: ctl: unknown key '%s'\n", key);
            }
        }
    } else if (!strncmp(line, "down ", 5)) {
        int col, bit;
        if (name_key(line + 5, &col, &bit) == 0) kbd_press((unsigned)col, (unsigned)bit);
        else fprintf(stderr, "emu6502: ctl: unknown key '%s'\n", line + 5);
    } else if (!strncmp(line, "up ", 3)) {
        int col, bit;
        if (name_key(line + 3, &col, &bit) == 0) kbd_release((unsigned)col, (unsigned)bit);
        else fprintf(stderr, "emu6502: ctl: unknown key '%s'\n", line + 3);
    } else if (!strncmp(line, "type ", 5)) {
        ctl_do_type(line + 5);
    } else if (!strncmp(line, "dump ", 5)) {
        if (ctl_dump(line + 5) != 0)
            fprintf(stderr, "emu6502: ctl: bad dump '%s'\n", line + 5);
    } else if (!strncmp(line, "watch ", 6)) {
        unsigned wa = 0, wl = 0;
        if (sscanf(line + 6, "%x:%x", &wa, &wl) >= 1) {
            watch_addr = (uint16_t)wa;
            watch_len = (uint16_t)(wl ? wl : 1);
            watch_hits = 0;
        } else {
            fprintf(stderr, "emu6502: ctl: bad watch '%s'\n", line + 6);
        }
    } else if (!strncmp(line, "poke ", 5)) {
        /* poke ADDR BYTE [ADDR BYTE ...] - writes through the bus model, so
         * `poke 1 34` really hides the I/O area and `poke 1 35` restores it */
        const char *p = line + 5;
        unsigned a = 0, v = 0;
        int n = 0, pairs = 0;
        while (sscanf(p, "%x %x%n", &a, &v, &n) == 2 && a < 0x10000) {
            wr((uint16_t)a, (uint8_t)v);
            pairs++;
            p += n;
            while (*p == ' ' || *p == '\t') p++;
        }
        if (!pairs)
            fprintf(stderr, "emu6502: ctl: bad poke '%s'\n", line + 5);
    } else if (!strncmp(line, "frame ", 6)) {
        /* render what the VIC-II would show right now (320x200 PPM) */
        if (vic_frame(line + 6) != 0)
            fprintf(stderr, "emu6502: ctl: cannot write frame '%s'\n", line + 6);
    } else if (!strncmp(line, "palette ", 8)) {
        /* dump the mock UCI Control-target palette (16 x RGB) */
        FILE *f = fopen(line + 8, "wb");
        if (f) {
            fwrite(uci_palette, 1, sizeof(uci_palette), f);
            fclose(f);
        } else {
            fprintf(stderr, "emu6502: ctl: cannot write '%s'\n", line + 8);
        }
    } else if (!strncmp(line, "trace ", 6)) {
        long from = 0, count = 2000;
        if (sscanf(line + 6, "%ld %ld", &from, &count) >= 1) {
            trace_from = (long)insns + from;
            trace_n = trace_from + count;
        }
    } else if (!strcmp(line, "quit")) {
        halted = 1;
    } else {
        fprintf(stderr, "emu6502: ctl: unknown command '%s'\n", line);
    }
}

static void ctl_poll(void) {
    /* apply scheduled presses and releases */
    int j = 0;
    for (int i = 0; i < nkeyev; i++) {
        struct keyev *e = &keyev[i];
        if (!e->pressed && e->press_at <= insns) {
            kbd_press(e->col, e->bit);
            e->pressed = 1;
        }
        if (e->release_at <= insns) {
            kbd_release(e->col, e->bit);
        } else {
            keyev[j++] = keyev[i];
        }
    }
    nkeyev = j;
    if (ctl_eof) return;
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(0, &rf);
        struct timeval tv = {0, 0};
        if (select(1, &rf, NULL, NULL, &tv) <= 0) break;
        char buf[256];
        ssize_t n = read(0, buf, sizeof(buf));
        if (n <= 0) { ctl_eof = 1; break; }
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') {
                ctl_line[ctl_line_len] = 0;
                ctl_exec(ctl_line);
                ctl_line_len = 0;
                if (halted) return;
            } else if (ctl_line_len < (int)sizeof(ctl_line) - 1) {
                ctl_line[ctl_line_len++] = buf[i];
            }
        }
    }
}

static uint8_t *load_file(const char *path, long *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)(n > 0 ? n : 1));
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fclose(f);
        free(buf);
        return NULL;
    }
    fclose(f);
    *out_len = n;
    return buf;
}

static int parse_num(const char *s, unsigned long *out) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 0);
    if (!end || *end != '\0')
        return -1;
    *out = v;
    return 0;
}

int main(int argc, char **argv) {
    const char *prog = NULL;
    long load_addr = -1;
    uint16_t entry = 0x080D;
    uint64_t max_insns = 2000000000ULL;
    int quiet = 0;
    unsigned long trap_addr = 0x10000; /* >= 0x10000: disabled */
    int trap_hit = 0;

    struct inj { unsigned addr; const char *path; } inj[64];
    int ninj = 0;
    struct dmp { unsigned addr, len; const char *path; } dmp[64];
    int ndmp = 0;
    struct rload { unsigned addr; const char *path; } rload[64];
    int nrload = 0;
    struct dmp rdmp[64];
    int nrdmp = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--max") && i + 1 < argc) {
            max_insns = strtoull(argv[++i], NULL, 0);
        } else if (!strcmp(argv[i], "--load") && i + 1 < argc) {
            load_addr = strtol(argv[++i], NULL, 0);
        } else if (!strcmp(argv[i], "--inject") && i + 1 < argc) {
            const char *s = argv[++i];
            const char *c = strchr(s, ':');
            if (!c || ninj >= 64) {
                fprintf(stderr, "bad --inject\n");
                return 2;
            }
            char ad[32];
            size_t n = (size_t)(c - s);
            if (n >= sizeof(ad)) return 2;
            memcpy(ad, s, n);
            ad[n] = 0;
            unsigned long a;
            if (parse_num(ad, &a)) return 2;
            inj[ninj].addr = (unsigned)a;
            inj[ninj].path = c + 1;
            ninj++;
        } else if (!strcmp(argv[i], "--dump") && i + 1 < argc) {
            const char *s = argv[++i];
            const char *c1 = strchr(s, ':');
            const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (!c1 || !c2 || ndmp >= 64) {
                fprintf(stderr, "bad --dump\n");
                return 2;
            }
            char b[64];
            size_t n = (size_t)(c1 - s);
            if (n >= sizeof(b)) return 2;
            memcpy(b, s, n);
            b[n] = 0;
            unsigned long a, l;
            if (parse_num(b, &a)) return 2;
            n = (size_t)(c2 - c1 - 1);
            if (n >= sizeof(b)) return 2;
            memcpy(b, c1 + 1, n);
            b[n] = 0;
            if (parse_num(b, &l)) return 2;
            dmp[ndmp].addr = (unsigned)a;
            dmp[ndmp].len = (unsigned)l;
            dmp[ndmp].path = c2 + 1;
            ndmp++;
        } else if (!strcmp(argv[i], "--reu-load") && i + 1 < argc) {
            const char *s = argv[++i];
            const char *c = strchr(s, ':');
            if (!c || nrload >= 64) {
                fprintf(stderr, "bad --reu-load\n");
                return 2;
            }
            char ad[32];
            size_t n = (size_t)(c - s);
            if (n >= sizeof(ad)) return 2;
            memcpy(ad, s, n);
            ad[n] = 0;
            unsigned long a;
            if (parse_num(ad, &a) || a >= 0x1000000UL) return 2;
            rload[nrload].addr = (unsigned)a;
            rload[nrload].path = c + 1;
            nrload++;
        } else if (!strcmp(argv[i], "--reu-save") && i + 1 < argc) {
            const char *s = argv[++i];
            const char *c1 = strchr(s, ':');
            const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (!c1 || !c2 || nrdmp >= 64) {
                fprintf(stderr, "bad --reu-save\n");
                return 2;
            }
            char b[64];
            size_t n = (size_t)(c1 - s);
            if (n >= sizeof(b)) return 2;
            memcpy(b, s, n);
            b[n] = 0;
            unsigned long a, l;
            if (parse_num(b, &a)) return 2;
            n = (size_t)(c2 - c1 - 1);
            if (n >= sizeof(b)) return 2;
            memcpy(b, c1 + 1, n);
            b[n] = 0;
            if (parse_num(b, &l) || a > 0x1000000UL ||
                    l > 0x1000000UL - a) {
                fprintf(stderr, "bad --reu-save range\n");
                return 2;
            }
            rdmp[nrdmp].addr = (unsigned)a;
            rdmp[nrdmp].len = (unsigned)l;
            rdmp[nrdmp].path = c2 + 1;
            nrdmp++;
        } else if (!strcmp(argv[i], "--trace") && i + 1 < argc) {
            trace_n = strtol(argv[++i], NULL, 0);
        } else if (!strcmp(argv[i], "--trace-from") && i + 1 < argc) {
            trace_from = strtol(argv[++i], NULL, 0);
        } else if (!strcmp(argv[i], "--trap") && i + 1 < argc) {
            if (parse_num(argv[++i], &trap_addr) || trap_addr > 0xFFFF) {
                fprintf(stderr, "bad --trap\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--uci")) {
            uci_on = 1;
        } else if (!strcmp(argv[i], "--no-reu")) {
            reu_on = 0;
        } else if (!strcmp(argv[i], "--reu-banks") && i + 1 < argc) {
            long nb = strtol(argv[++i], NULL, 0);
            if (nb < 1 || nb > 256) {
                fprintf(stderr, "bad --reu-banks (1..256)\n");
                return 2;
            }
            reu_banks = (int)nb;
        } else if (!strcmp(argv[i], "--no-turbo")) {
            turbo_on = 0;
        } else if (!strcmp(argv[i], "--charrom") && i + 1 < argc) {
            FILE *cf = fopen(argv[++i], "rb");
            if (!cf || fread(charrom, 1, sizeof(charrom), cf) != sizeof(charrom)) {
                fprintf(stderr, "bad --charrom\n");
                if (cf) fclose(cf);
                return 2;
            }
            fclose(cf);
            vic_charrom = 1;
        } else if (!strcmp(argv[i], "--ctl")) {
            ctl_on = 1;
        } else if (!strcmp(argv[i], "--quiet")) {
            quiet = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        } else if (!prog) {
            prog = argv[i];
        } else {
            entry = (uint16_t)strtoul(argv[i], NULL, 0);
        }
    }
    if (!prog) {
        fprintf(stderr, "usage: emu6502 [options] prog.prg [entry]\n");
        return 2;
    }

    long n;
    uint8_t *buf = load_file(prog, &n);
    if (!buf) return 2;
    if (load_addr < 0) {
        if (n < 2) {
            free(buf);
            return 2;
        }
        load_addr = buf[0] | (buf[1] << 8);
        memcpy(mem + load_addr, buf + 2, (size_t)n - 2);
    } else {
        memcpy(mem + load_addr, buf, (size_t)n);
    }
    free(buf);

    for (int i = 0; i < ninj; i++) {
        long m;
        uint8_t *ib = load_file(inj[i].path, &m);
        if (!ib) return 2;
        for (long k = 0; k < m; k++) mem[(inj[i].addr + k) & 0xFFFF] = ib[k];
        free(ib);
    }
    for (int i = 0; i < nrload; i++) {
        long m;
        uint8_t *ib = load_file(rload[i].path, &m);
        if (!ib) return 2;
        if (m < 0 || (unsigned long)m > 0x1000000UL - rload[i].addr) {
            fprintf(stderr, "emu6502: REU preload exceeds 16 MB\n");
            free(ib);
            return 2;
        }
        if (reu_alloc() != 0) {
            free(ib);
            return 3;
        }
        memcpy(reu + rload[i].addr, ib, (size_t)m);
        free(ib);
    }

    pc = entry;
    sp = 0xFF;
    p = FLAG_U | FLAG_I;
    a = x = y = 0;
    halted = 0;
    insns = 0;
    memcpy(uci_palette, uci_palette_default, 48);
    /* KERNAL power-on VIC state: text mode, screen $0400, char ROM, light
     * blue border, blue background */
    memset(vic, 0, sizeof(vic));
    vic[0x11] = 0x1B;
    vic[0x16] = 0x08;
    vic[0x18] = 0x15;
    vic[0x20] = 0x0E;
    vic[0x21] = 0x06;
    vic_dd00 = 0x03;
    cpu_port = 0x37; /* KERNAL boot state: LORAM=1, HIRAM=1, CHAREN=1 */
    uci_debug = getenv("EMU_UCI_DEBUG") != NULL;
    const char *tr = getenv("EMU_TRACE_RESP");
    uci_trace_resp = tr ? atoi(tr) : 0;
    const char *rh = getenv("EMU_RAND_HEX");
    if (rh) {
        size_t hl = strlen(rh);
        rand_hex_len = 0;
        for (size_t i = 0; i + 1 < hl && rand_hex_len < (int)sizeof(rand_hex); i += 2) {
            unsigned b = 0;
            if (sscanf(rh + i, "%2x", &b) == 1) rand_hex[rand_hex_len++] = (uint8_t)b;
        }
    }
    const char *wh = getenv("EMU_WATCH");
    if (wh) {
        unsigned wa = 0, wl = 0;
        if (sscanf(wh, "%x:%x", &wa, &wl) >= 1) {
            watch_addr = (uint16_t)wa;
            watch_len = wl ? (uint16_t)wl : 1;
        }
    }
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    tod_last_insn = 0;
    tod_ticks = 0;
    tod_real = getenv("EMU_TOD_REAL") != NULL;
    tod_wall_t0 = tod_wall();

    while (!halted && insns < max_insns) {
        if (trace_n > 0 && (long)insns >= trace_from && (long)insns < trace_n)
            fprintf(stderr, "%llu pc=$%04X a=$%02X x=$%02X y=$%02X sp=$%02X p=$%02X\n",
                    (unsigned long long)insns, pc, a, x, y, sp, p);
        step();
        if (pc == trap_addr) {
            trap_hit = 1;
            break;
        }
        if ((insns & 0x3FFFu) == 0) {
            tod_update(insns);
            if (ctl_on) ctl_poll();
        }
    }

    if (trap_hit) {
        /* reported even with --quiet: this is the harness result */
        fprintf(stderr, "emu6502: trap at $%04X after %llu instructions\n",
                (unsigned)pc, (unsigned long long)insns);
    } else if (!quiet) {
        fprintf(stderr, "emu6502: %s %llu instructions, pc=$%04X\n",
                halted ? "halted at" : "LIMIT", (unsigned long long)insns, pc);
    }

    for (int i = 0; i < ndmp; i++) {
        FILE *f = fopen(dmp[i].path, "wb");
        if (!f) {
            perror(dmp[i].path);
            return 2;
        }
        fwrite(mem + dmp[i].addr, 1, dmp[i].len, f);
        fclose(f);
    }
    if (nrdmp && reu_alloc() != 0)
        return 3;
    for (int i = 0; i < nrdmp; i++) {
        FILE *f = fopen(rdmp[i].path, "wb");
        if (!f) {
            perror(rdmp[i].path);
            return 2;
        }
        int ok = fwrite(reu + rdmp[i].addr, 1, rdmp[i].len, f) == rdmp[i].len;
        if (fclose(f) != 0) ok = 0;
        if (!ok) {
            fprintf(stderr, "emu6502: could not save REU range to %s\n",
                    rdmp[i].path);
            return 2;
        }
    }
    if (uci_fd >= 0) close(uci_fd);
    if (!halted && !trap_hit)
        return 1;
    return 0;
}
