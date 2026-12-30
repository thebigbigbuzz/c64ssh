# Vendored crypto libraries

Pre-built cc65 archives and headers used by the SSH crypto/KEX/public-key
modules. Everything here is third-party code; our own wrappers live in
`src/ssh_*.s`. See [`THIRD-PARTY-NOTICES.md`](../../THIRD-PARTY-NOTICES.md) for
licensing notes.

| File | Upstream | Commit | How it was built |
|---|---|---|---|
| `x25519.a` | [JC-000/c64-x25519](https://github.com/JC-000/c64-x25519) | `1fbf967467100ba089943724a4067b14fb117dd5` | `make lib-x25519-onchip CONTRACT_DEFINES='-D SHARED_SQTAB_INIT=1 -D LIB_SHARED_SQTAB_BASE=0x9c00 -D LIB_NO_BARE_EXPORTS=1'` |
| `sha2-sha256.a` | [JC-000/c64-sha2](https://github.com/JC-000/c64-sha2) | `846a49fe81f34a58e943dd9dadcfff9413e316f8` | `make lib-sha256` |
| `nistcurves-p256-comb-onchip.a` | [JC-000/c64-nist-curves](https://github.com/JC-000/c64-nist-curves) | `5b767d8f19fc1b8c6f76c2626ddedad5c8452d7a` | `make lib-p256-comb-onchip CONTRACT_DEFINES='-D LIB_NO_BARE_EXPORTS=1'` |
| `chacha20poly1305-compact.a` | [JC-000/c64-ChaCha20-Poly1305](https://github.com/JC-000/c64-ChaCha20-Poly1305) | `d99f832c310890370c5895ae79495e35c18f954c` | compact profile (`make lib` / `LIB_VARIANT_COMPACT`), MIT License |

Headers copied alongside the archives:

- `x25519.inc` — from c64-x25519 (the same header serves the on-chip profile;
  consumers assemble with `-D X25519_ONCHIP_MUL=1` when they include it).
- `nistcurves.inc` and `nistcurves_sqtab_base.inc` — from c64-nist-curves.
- `chacha20poly1305.inc` — from c64-ChaCha20-Poly1305 (the compact archive's
  public interface; used by `src/ssh_cipher.s` for ChaCha20/Poly1305).

Licence texts: `LICENSES/c64-x25519.LICENSE`, `LICENSES/c64-sha2.LICENSE`,
`LICENSES/c64-chacha20-poly1305.LICENSE` (MIT). c64-nist-curves ships no
licence file at the pinned commit — see `THIRD-PARTY-NOTICES.md`.

## Why these build flags

- **Shared quarter-square table (`$9C00–$9FFF`).** Both x25519 and
  nist-curves need a 1 KB quarter-square multiply table. The nist-curves
  archive owns `mul_tables_init` and places the table at its default base
  `$9C00` (see `src/ssh_client.cfg`). x25519 is rebuilt with
  `SHARED_SQTAB_INIT=1` and `LIB_SHARED_SQTAB_BASE=0x9c00` so its
  `sqtab_init` is a no-op/deferred and both libraries share the one table
  built once at boot by `mul_tables_init`.
- **`LIB_NO_BARE_EXPORTS=1`.** Suppresses the deprecated unprefixed
  `LIB_VERSION_*` / `LIB_PRECALC_*` / `mul_*` symbols that collide when two
  c64-lib-contract libraries are linked together.
- **On-chip profile.** The archives use on-chip multiply generators, which
  avoid REU DMA for field multiplication and scale with C64U turbo speed.
  The P-256 Lim-Lee comb table occupies REU bank 2 and is built by
  `ec_precompute_256` on a cache miss; the full client separately uses REU for
  known-host records and scrollback.

## Rebuilding

The upstream trees must be cloned at the pinned commits; the build needs only
cc65. The c64-ChaCha20-Poly1305 archive was built with the library's compact
profile target; rebuild it from the pinned commit (its `make lib` builds
`build/lib/chacha20poly1305.a` and `build/lib/chacha20poly1305.inc`). Example
(adjust paths):

```sh
# c64-sha2
git clone https://github.com/JC-000/c64-sha2
cd c64-sha2 && git checkout 846a49fe81f34a58e943dd9dadcfff9413e316f8
make lib-sha256
cp build/lib/sha2-sha256.a "$OLDPWD/vendor/crypto/"

# c64-nist-curves
git clone https://github.com/JC-000/c64-nist-curves
cd c64-nist-curves && git checkout 5b767d8f19fc1b8c6f76c2626ddedad5c8452d7a
make lib-p256-comb-onchip CONTRACT_DEFINES='-D LIB_NO_BARE_EXPORTS=1'
cp build/lib/nistcurves-p256-comb-onchip.a "$OLDPWD/vendor/crypto/"
cp build/lib/nistcurves.inc build/lib/nistcurves_sqtab_base.inc "$OLDPWD/vendor/crypto/"

# c64-x25519
git clone https://github.com/JC-000/c64-x25519
cd c64-x25519 && git checkout 1fbf967467100ba089943724a4067b14fb117dd5
make lib-x25519-onchip CONTRACT_DEFINES='-D SHARED_SQTAB_INIT=1 -D LIB_SHARED_SQTAB_BASE=0x9c00 -D LIB_NO_BARE_EXPORTS=1'
cp build/lib/x25519-onchip.a "$OLDPWD/vendor/crypto/x25519.a"
cp build/lib/x25519.inc "$OLDPWD/vendor/crypto/"
```

Each library's `make lib-verify` is run as part of those targets and should
pass; do not vendor an archive whose self-check fails.

## Licences

- c64-x25519: MIT — `LICENSES/c64-x25519.LICENSE`.
- c64-sha2: MIT — `LICENSES/c64-sha2.LICENSE`.
- c64-nist-curves: the upstream repository contains **no LICENSE file** at
  the pinned commit. Only its compiled archive and shipped headers are
  vendored here; see `THIRD-PARTY-NOTICES.md` for the provenance note.

## API notes that matter to our code

- All field/scalar buffers are little-endian; SSH wire values are big-endian
  and are byte-reversed with `fp_reverse32`.
- `ec_scalar_mul` takes `ec_scalar_ptr` pointing at a 32-byte **big-endian**
  scalar and computes `k·G` into `ec_p3`; it requires `ec_precompute_256` to
  have been called. It leaves a copy of the scalar in `cm_k`.
- `ec_jacobian_to_affine` writes `ec_affine_x`/`ec_affine_y` (LE) and returns
  C=0 on success, C=1 for the point at infinity.
- `fp_mod_mul_n` requires at least one operand `< n`; `fp_mod_add` requires
  both inputs canonical (`< n`); `fp_mod_inv` writes `fp_r0` and returns C=0
  on success.
- All P-256 scalar multiplies are documented as non-constant-time and only
  for public scalars; see the limitations section of
  `docs/CRYPTO-KEX-AUTH.md`.
