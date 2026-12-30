# SPDX-License-Identifier: GPL-3.0-or-later
# C64SSH build (pure ca65/ld65 assembly; cc65 is used only as the assembler)
#
# Targets:
#   make            build the C64SSH client PRG, M0 video + UCI spike PRGs,
#                   crypto/cipher test PRGs, the fast 6502 emulator,
#                   fonts/cards/previews
#   make client     build the two SSH client PRGs: build/c64ssh40.prg (40x25
#                   full-colour) and build/c64ssh80.prg (80x25 monochrome)
#   make crypto     build the SSH crypto/KEX/public-key test harness
#   make ciphers    build the ChaCha20-Poly1305 record-cipher test harness
#   make emu        build tools/emu6502 (dev/test emulator)
#   make test       run all host harnesses:
#                     tests/test_m0_video.py (py65)
#                     tests/test_m0_uci.py   (py65)
#                     tests/test_emu6502.py  (Klaus Dormann 6502 functional test)
#                     tests/test_crypto.py   (emu6502, pure-Python oracle)
#                     tests/test_cipher.py   (emu6502, pure-Python oracle)
#                     tests/test_client.py   (hardware, profiles, login UI,
#                                             password auth vs mock server, REU
#                                             cache, end-to-end vs local sshd)
#   make clean      remove build artifacts (generated files are rebuilt)
#
# Requires cc65 (ca65, ld65) on PATH.  tests/test_crypto.py,
# tests/test_cipher.py and tests/test_client.py need only the Python
# standard library; tests/test_client.py's end-to-end run also needs an
# OpenSSH sshd binary (it skips that part when none is found).

CA65       ?= ca65
LD65       ?= ld65
CC         ?= cc
PYTHON     ?= python3

BUILD      := build
FONT_DIR   := $(BUILD)/fonts
CARD_DIR   := $(BUILD)/cards
PREVIEW    := $(BUILD)/preview

FONT_DEPS  := tools/make_fonts.py \
              tools/fonts/font8x8_basic.h tools/fonts/font8x8_ext_latin.h \
              tools/fonts/font8x8_box.h tools/fonts/font8x8_block.h \
              tools/fonts/font8x8_misc.h tools/fonts/atari800-normal.bdf

FONTS      := $(FONT_DIR)/font8x8_c64.bin $(FONT_DIR)/font4x8_c64.bin \
              $(FONT_DIR)/font8x8_c64_128.bin $(FONT_DIR)/font4x8_c64_128.bin
CARDS      := $(CARD_DIR)/card40_text.bin $(CARD_DIR)/card40_color.bin \
              $(CARD_DIR)/card40_attr.bin $(CARD_DIR)/card80_text.bin \
              $(CARD_DIR)/card80_attr.bin
PREVIEWS   := $(PREVIEW)/card40_color.png $(PREVIEW)/card80_green.png \
              $(PREVIEW)/card80_amber.png $(PREVIEW)/card80_white.png \
              $(PREVIEW)/atlas8.png $(PREVIEW)/atlas4.png

M0_OBJ     := $(BUILD)/m0_video.o
M0_PRG     := $(BUILD)/m0_video.prg
M0_MAP     := $(BUILD)/m0_video.map

UCI_OBJ    := $(BUILD)/m0_uci.o
UCI_PRG    := $(BUILD)/m0_uci.prg
UCI_MAP    := $(BUILD)/m0_uci.map

# --- SSH crypto / KEX / public-key harness ----------------------------------
CRYPTO_DIR := vendor/crypto
CRYPTO_INC := -I src -I $(CRYPTO_DIR)
CRYPTO_OBJS := $(BUILD)/ssh_zp.o $(BUILD)/ssh_data.o $(BUILD)/ssh_strings.o \
               $(BUILD)/ssh_wire.o $(BUILD)/ssh_kex.o $(BUILD)/ssh_pubkey.o \
               $(BUILD)/crypto_test.o
CRYPTO_PRG := $(BUILD)/crypto_test.prg
CRYPTO_MAP := $(BUILD)/crypto_test.map
CRYPTO_LBL := $(BUILD)/crypto_test.lbl
CRYPTO_LIBS := $(CRYPTO_DIR)/nistcurves-p256-comb-onchip.a \
               $(CRYPTO_DIR)/x25519.a \
               $(CRYPTO_DIR)/sha2-sha256.a

# --- ChaCha20-Poly1305 cipher test harness --------------------------------
CIPHER_PRG := $(BUILD)/cipher_test.prg
CIPHER_MAP := $(BUILD)/cipher_test.map
CIPHER_LBL := $(BUILD)/cipher_test.lbl
CHACHA_LIB := $(CRYPTO_DIR)/chacha20poly1305-compact.a
CIPHER_OBJS := $(BUILD)/cipher_test.o $(BUILD)/ssh_cipher.o \
               $(BUILD)/chacha_zp.o
# Link order matters: crypto_test.o must come first so basic_stub/start land
# at $0801/$080D.  The vendor archives follow the application objects.
CRYPTO_LINK_OBJS := $(BUILD)/crypto_test.o $(BUILD)/ssh_wire.o \
                    $(BUILD)/ssh_kex.o $(BUILD)/ssh_pubkey.o \
                    $(BUILD)/ssh_zp.o $(BUILD)/ssh_data.o \
                    $(BUILD)/ssh_strings.o
EMU        := $(BUILD)/emu6502

# --- C64SSH client ----------------------------------------------------------
# The client is built as two separate PRGs so each carries only the renderer,
# font and terminal buffers its display mode needs (-D BUILD40 / -D BUILD80):
#   build/c64ssh40.prg   40x25 full-colour client  (menu 1, 5)
#   build/c64ssh80.prg   80x25 monochrome client   (menu 2/3/4, 5; amber CRT)
CLIENT_SRCS_FULL := c64ssh ssh_transport terminal render keyboard client_data \
                    client_buffers client_zp chacha_zp ssh_net hwcheck \
                    reu_cache hostkeys amber ssh_cipher ssh_kex ssh_pubkey \
                    ssh_wire ssh_strings login ssh_zp scrollback
CLIENT_SRCS_40   := $(filter-out amber,$(CLIENT_SRCS_FULL))
# Link order matters: c64ssh.o first so BOOT lands at $0801 (BASIC SYS 2061).
CLIENT40_OBJS := $(addprefix $(BUILD)/40/,$(addsuffix .o,$(CLIENT_SRCS_40)))
CLIENT80_OBJS := $(addprefix $(BUILD)/80/,$(addsuffix .o,$(CLIENT_SRCS_FULL)))
CLIENT40_PRG  := $(BUILD)/c64ssh40.prg
CLIENT80_PRG  := $(BUILD)/c64ssh80.prg
CLIENT_PRG    := $(CLIENT40_PRG) $(CLIENT80_PRG)
CLIENT_LIBS := $(CRYPTO_DIR)/nistcurves-p256-comb-onchip.a \
               $(CRYPTO_DIR)/x25519.a $(CRYPTO_DIR)/sha2-sha256.a \
               $(CHACHA_LIB)

.PHONY: all fonts cards previews client crypto ciphers emu test test-hw clean

all: $(CLIENT_PRG) $(M0_PRG) $(UCI_PRG) $(CRYPTO_PRG) $(CIPHER_PRG) $(EMU) $(PREVIEWS)

# build/ is not in source control: create it on demand (order-only prerequisite
# so a fresh `make` after `make clean` works).
$(BUILD):
	mkdir -p $(BUILD)

$(FONTS): $(FONT_DEPS) | $(BUILD)
	$(PYTHON) tools/make_fonts.py

$(CARDS) $(PREVIEWS): tools/gen_cards.py $(FONTS)
	$(PYTHON) tools/gen_cards.py

fonts: $(FONTS)
cards: $(CARDS)
previews: $(PREVIEWS)

$(M0_OBJ): src/m0_video.s $(FONTS) $(CARDS) | $(BUILD)
	$(CA65) -o $@ --bin-include-dir $(FONT_DIR) --bin-include-dir $(CARD_DIR) $<

$(M0_PRG): $(M0_OBJ) src/m0_video.cfg | $(BUILD)
	$(LD65) -C src/m0_video.cfg -m $(M0_MAP) -o $@ $(M0_OBJ)

$(UCI_OBJ): src/m0_uci.s src/m0_uci_config.inc $(FONTS) | $(BUILD)
	$(CA65) -I src -o $@ --bin-include-dir $(FONT_DIR) $<

$(UCI_PRG): $(UCI_OBJ) src/m0_uci.cfg | $(BUILD)
	$(LD65) -C src/m0_uci.cfg -m $(UCI_MAP) -o $@ $(UCI_OBJ)

# --- crypto / KEX / public-key ----------------------------------------------
$(BUILD)/%.o: src/%.s src/ssh_defs.inc | $(BUILD)
	$(CA65) $(CRYPTO_INC) -o $@ $<

$(CRYPTO_PRG): $(CRYPTO_LINK_OBJS) src/ssh_client.cfg $(CRYPTO_LIBS) | $(BUILD)
	$(LD65) -C src/ssh_client.cfg -m $(CRYPTO_MAP) -Ln $(CRYPTO_LBL) \
	    -o $@ $(CRYPTO_LINK_OBJS) $(CRYPTO_LIBS)

$(EMU): tools/emu6502.c | $(BUILD)
	$(CC) -O2 -o $@ $<

$(CIPHER_PRG): $(CIPHER_OBJS) src/cipher_test.cfg $(CHACHA_LIB) $(CRYPTO_DIR)/nistcurves-p256-comb-onchip.a | $(BUILD)
	$(LD65) -C src/cipher_test.cfg -m $(CIPHER_MAP) -Ln $(CIPHER_LBL) \
	    -o $@ $(CIPHER_OBJS) $(CHACHA_LIB) $(CRYPTO_DIR)/nistcurves-p256-comb-onchip.a

crypto: $(CRYPTO_PRG)
ciphers: $(CIPHER_PRG)
emu: $(EMU)
client: $(CLIENT40_PRG) $(CLIENT80_PRG)

# --- C64SSH client build -----------------------------------------------------
# src/ssh_config.inc holds the C64's private key and is git-ignored. On a fresh
# clone, generate a default one (placeholder host, new random key) when missing;
# reconfigure it with tools/sshconfig.py before connecting to a real server.
src/ssh_config.inc:
	$(PYTHON) tools/sshconfig.py

$(BUILD)/40 $(BUILD)/80:
	mkdir -p $@

# Variant objects: every client module is assembled once per build with its
# display define (-D BUILD40 / -D BUILD80).
$(BUILD)/40/%.o: src/%.s src/ssh_defs.inc $(FONTS) | $(BUILD)/40
	$(CA65) $(CRYPTO_INC) -D BUILD40 --bin-include-dir $(FONT_DIR) -o $@ $<
$(BUILD)/80/%.o: src/%.s src/ssh_defs.inc $(FONTS) | $(BUILD)/80
	$(CA65) $(CRYPTO_INC) -D BUILD80 --bin-include-dir $(FONT_DIR) -o $@ $<

$(BUILD)/40/c64ssh.o $(BUILD)/40/ssh_net.o: src/ssh_config.inc
$(BUILD)/80/c64ssh.o $(BUILD)/80/ssh_net.o: src/ssh_config.inc

$(CLIENT40_PRG): $(CLIENT40_OBJS) src/c64ssh.cfg $(CLIENT_LIBS) | $(BUILD)
	$(LD65) -C src/c64ssh.cfg -m $(BUILD)/c64ssh40.map -Ln $(BUILD)/c64ssh40.lbl \
	    -o $@ $(CLIENT40_OBJS) $(CLIENT_LIBS)

$(CLIENT80_PRG): $(CLIENT80_OBJS) src/c64ssh.cfg $(CLIENT_LIBS) | $(BUILD)
	$(LD65) -C src/c64ssh.cfg -m $(BUILD)/c64ssh80.map -Ln $(BUILD)/c64ssh80.lbl \
	    -o $@ $(CLIENT80_OBJS) $(CLIENT_LIBS)

test: all
	$(PYTHON) tests/test_m0_video.py
	$(PYTHON) tests/test_m0_uci.py
	$(PYTHON) tests/test_emu6502.py
	$(PYTHON) tests/test_crypto.py
	$(PYTHON) tests/test_cipher.py
	$(PYTHON) tests/test_client.py

# Real hardware: finds a C64 Ultimate on the LAN (UDP ident on port 64, or
# C64U_HOST=address), runs the client on it through the REST API and does a
# full SSH session back to a throwaway sshd on this machine.  Skips cleanly
# when no device is found; not part of `make test`.
test-hw: all
	$(PYTHON) tests/test_hw_c64u.py

clean:
	rm -rf $(BUILD)
