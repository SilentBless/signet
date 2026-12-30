<div align="center">

<img src="docs/assets/signet.svg" alt="Signet — clean-room cryptography and fast hashes in Blood" width="100%">

**Clean-room cryptography, post-quantum KEMs and signatures, and SIMD hashes in [Blood](https://blood-lang.org).**

[Quick start](#quick-start) · [Signet vs OpenSSL](#how-signet-differs-from-openssl) · [Benchmarks](#benchmarks-on-apple-m4-max) · [Constant-time audit](#how-constant-time-auditing-works) · [Modules](#modules-and-standards) · [Guide](#guide) · [Development](#development)

</div>

Signet implements modern RFC and FIPS cryptographic primitives, strict ASN.1 DER/PEM key codecs, and high-speed non-cryptographic checksums from scratch in pure Blood (`caps: []`, zero C or assembly FFI):

- **Zero heap allocations in core primitives.** Digests, checksums, ciphers, AEADs, MACs, elliptic curves, 2048–4096-bit Montgomery RSA, ML-KEM, ML-DSA, X-Wing, and HPKE run on the stack and write directly into caller slices.
- **Linear secrets and non-equatable tags.** `linear SecretBox<T>` holds key material in a single heap slot, prints as `"<REDACTED>"`, and forces explicit `.wipe()` cleanup via volatile stores. `Tag16`, `Tag32`, `Tag48`, and `Tag64` omit `Eq` so callers cannot compare MAC tags with variable-time `==`.
- **Machine-code constant-time verification.** Every release kernel is checked at the compiled instruction level (`-O3`) across four automated gates: AArch64 and x86-64 zero-division disassembly scans, **BINSEC/Rel 0.11.2** symbolic execution (including stack secret-erasure proofs), and **Valgrind `ctgrind`** dynamic taint tracking.
- **SIMD and `clmul` kernels.** 8-way (`simd<u32, 8>`) transposed ChaCha20 and BLAKE3, 16-block (`simd<u64, 4>`) bitsliced AES, `simd<u64, 4>` BLAKE2b / XXH3 / Argon2 permutations, precomputed `32 × 8` curve tables, and hardware carry-less multiply (`std.u64.clmul`) GF(2) folding.

> [!WARNING]
> **Signet has not undergone an independent third-party human cryptographic audit.** Automated binary verification (`make verify-ct`) proves instruction-level properties on tested targets, not absence of logic bugs or physical hardware side channels. Evaluate your threat model before production use.

---

## Quick start

Install [Blood 0.0.26](https://github.com/anomalyco/blood/releases/tag/v0.0.26), create a project, and add `signet`:

```sh
blood new hello && cd hello
blood pkg add github:SilentBless/signet@v0.1.0 --path pkg/signet
```

Add an X-Wing hybrid post-quantum key exchange and in-place `XChaCha20-Poly1305` seal/open test to `main.blood`, then run `blood test --release`:

```rust
test "establish a hybrid X-Wing key and seal a message in place" {
    let sk_seed = [0x42u8; 32]
    let encaps_seed = [0x77u8; 64]
    let pk = [0u8; 1216]
    let kem_ct = [0u8; 1120]

    signet.pqc.xwing_keygen(sk_seed, mut pk)
    let shared_sender = signet.pqc.xwing_encaps(pk, encaps_seed, mut kem_ct)?
    let shared_recip = signet.pqc.xwing_decaps(sk_seed, kem_ct)?

    let key = signet.SecretBox.from_mut(mut shared_sender)
    defer key.wipe()

    let nonce = [0x11u8; 24]
    let buf = b"confidential payload"
    let send_key = [0u8; 32]
    for i in 0..32 { send_key[i] = key.expose()[i] }

    let tag = signet.aead.xchacha20_poly1305_seal_in_place(send_key, nonce, b"header-aad", mut buf)?
    signet.wipe(mut send_key)

    signet.aead.xchacha20_poly1305_open_in_place(shared_recip, nonce, b"header-aad", mut buf, tag.to_bytes())?
    signet.wipe(mut shared_recip)
    assert buf.eq(b"confidential payload")
}
```

Here is what happened:

- **`xwing_encaps` combines ML-KEM-768 and X25519.** Even if a quantum attacker breaks X25519 or a future flaw weakens ML-KEM-768 alone, the 32-byte shared secret remains protected by the unbroken half.
- **`SecretBox.from_mut` wipes the caller's stack array.** Moving `shared_sender` into `SecretBox` zeroes `shared_sender` in place and boxes the secret so later moves copy only a 24-byte header, never key bytes. Because `SecretBox` is `linear`, forgetting `key.wipe()` is a compile-time error.
- **Failed decryption never exposes unauthenticated plaintext.** `xchacha20_poly1305_open_in_place` checks the 16-byte Poly1305 tag in constant time before decrypting. If authentication fails, Signet wipes `buf` to all zeros before returning `signet.Error.AuthFailed`.
- **Depending on `signet` asks for zero OS permissions (`caps: []`).** Deterministic seeds go in explicitly, as specified by the RFCs and FIPS standards. When you want OS randomness (`fill_random`, `random_bytes32`, `random_secret32`), add the optional `pkg/signet_sys` package (`caps: [.Random]`).

---

## How Signet differs from OpenSSL

OpenSSL grew over decades as a C toolkit combining low-level primitives (`libcrypto`), X.509 certificate policies, and network TLS state machines (`libssl`) behind heap-allocated pointers. Signet takes a narrower, statically checked design tailored to Blood:

| Dimension | OpenSSL (`libcrypto` / `libssl`) | Signet (`pkg/signet`) |
|---|---|---|
| **Scope boundary** | Bundles primitives, ASN.1/X.509 PKI policy, and TLS/DTLS/QUIC state machines in one distribution | Pure `libcrypto` + strict key codecs (DER, PEM, PKCS#8, SPKI, SEC1) + RFC 9180 HPKE. Session protocols (TLS 1.3, SSH, Noise) and X.509 path policy live in separate packages on top |
| **Secret lifetime & memory** | Heap-allocated `EVP_*` contexts and reference-counted C pointers; caller remembers `OPENSSL_cleanse` and `*_free` | Stack-allocated structs (`0` heap allocations across core primitives) + compiler-enforced `linear SecretBox<T>` that refuses implicit drops or copies and formats as `"<REDACTED>"` |
| **Big integers & curves** | General-purpose heap `BIGNUM` library alongside per-curve assembly | No general-purpose heap `BigInt`. Every curve uses dedicated fixed-width limbs (`5×51`-bit `Fe25519`, `4×64` / `6×64` Montgomery limbs) and RSA uses a fixed `[u64; 64]` stack Montgomery engine with CRT fault checking |
| **Software AES & GF($2^{128}$)** | Hardware AES-NI / ARMv8-AES assembly with table-based fallbacks on older targets | Zero S-box or T-table lookups in memory. 16-block (`simd<u64, 4>`) Boyar–Peralta bitsliced AES paired with hardware `clmul` (`pclmulqdq` / `pmull`) POLYVAL and GHASH |
| **Tags & padding errors** | Raw byte buffers (`CRYPTO_memcmp` left to caller discipline) | Distinct `Tag16`, `Tag32`, `Tag48`, `Tag64` types without `std.Eq`; all tag, key-wrap, signature, and Manger-safe RSA-OAEP failures collapse into `Error.AuthFailed` and zeroize output slices |
| **Capabilities & FFI** | C/ASM shared library requiring native toolchains and FFI grants | `caps: []` and zero `ffi` blocks in `pkg/signet`. Compiles anywhere Blood compiles, including sandboxed and WebAssembly targets, with no `--allow-ffi` or `--caps Random` prompt |
| **Legacy surface** | Carries MD5, SHA-1, DES/3DES, RC4, RSA PKCS#1 v1.5 encryption, and BER quirks for historical compatibility | Modern algorithms only. No MD5, SHA-1, DES, RC4, or PKCS#1 v1.5 decryption (`rsa_pkcs1v15_verify` is signature-verify only; `DerReader` rejects non-canonical BER) |

---

## Benchmarks on Apple M4 Max

Measured on **Apple M4 Max** (macOS `arm64`), comparing `blood 0.0.26 --release` against **`OpenSSL 4.1.0`** (`clang -O3 -arch arm64`, native ARMv8 crypto assembly enabled). Every Signet row below was verified with `std.perf.heap_allocs() == 0`.

### Public-key and post-quantum operations

| Operation | Signet (`ops/s`) | Signet latency | OpenSSL 4.1.0 (`ops/s`) | Signet vs OpenSSL |
|---|---:|---:|---:|---|
| `curve.x25519_public_key` (keygen) | **136,184** | ~7 µs | 62,699 | **2.17× faster (+117%)** |
| `curve.x25519` (ECDH shared secret) | **40,013** | ~24 µs | 27,347 – 50,828 | Parity (encaps–decaps range) |
| `curve.ed25519_sign` (RFC 8032) | **76,901** | ~13 µs | 62,184 | **1.24× faster (+24%)** |
| `curve.ed25519_verify` (strict, Straus wNAF) | **36,722** | ~27 µs | 25,394 | **1.45× faster (+45%)** |
| `curve.p256_ecdsa_sign_sha256` (RFC 6979) | **34,666** | ~28 µs | — | Fixed-base `32×8` Montgomery RCB15 |
| `curve.p256_ecdsa_verify_sha256` | **19,290** | ~51 µs | — | Jacobian Straus interleaved wNAF |
| `curve.secp256k1_schnorr_sign` (BIP-340) | **35,222** | ~28 µs | — | Fixed-base `32×8` Solinas RCB15 |
| `curve.secp256k1_schnorr_verify` (BIP-340) | **22,907** | ~43 µs | — | Jacobian Straus interleaved wNAF |
| `pqc.ml_kem_768_encaps` (FIPS 203) | **62,989** | ~15 µs | 64,494 | **98% of OpenSSL** |
| `pqc.ml_kem_768_decaps` (FIPS 203) | **49,262** | ~20 µs | 41,615 | **1.18× faster (+18%)** |
| `pqc.ml_dsa_65_sign` (FIPS 204) | **4,371** | ~228 µs | 3,121 | **1.40× faster (+40%)** |
| `pqc.ml_dsa_65_verify` (FIPS 204) | **20,705** | ~48 µs | 15,888 | **1.30× faster (+30%)** |

### Streaming hashes, checksums, and AEAD (64 KiB buffer)

| Primitive (64 KiB input) | Signet (`MB/s`) | OpenSSL 4.1.0 (`MB/s`) | Notes |
|---|---:|---:|---|
| `checksum.xxh3_64` (SIMD) | **11,235** | — | 11.24 GB/s (`simd<u64, 4>` stripe accumulators) |
| `checksum.crc32` (`clmul` fold) | **3,000** | — | 3.00 GB/s via `std.u64.clmul` (`pmull` / `pclmulqdq`) |
| `hash.blake3` (8-way SIMD) | **2,620** | — | 2.62 GB/s transposed 8-chunk `simd<u32, 8>` tree |
| `aead.chacha20_poly1305` (in-place) | **1,786 – 1,955** | 2,324 | **77–84% of OpenSSL** (8-block SIMD ChaCha20 + 4-way SIMD / radix-$2^{44}$ Poly1305) |
| `hash.blake2b512` (unrolled SIMD) | **1,542** | 1,407 | **1.10× faster (+10%)** (`simd<u64, 4>` row vectors) |
| `hash.sha3_256` (25-reg Keccak) | **1,034** | 1,108 | **93% of OpenSSL** (pure 64-bit registers vs ARMv8.2-SHA3 silicon) |
| `hash.sha512` (unrolled pure) | **990** | 1,843 | **54% of OpenSSL** (pure software vs ARMv8.2 `FEAT_SHA512` silicon) |
| `hash.blake2s256` (unrolled SIMD) | **921** | — | `simd<u32, 4>` row vectors |
| `hash.sha256` (unrolled pure) | **613** | 3,276 | **19% of OpenSSL** (pure software vs ARMv8 `SHA256H` silicon) |
| `aead.aes128_gcm` (`simd<u64, 4>` `ct64`) | **486 – 518** | — | ~0.5 GB/s table-free 16-block bitsliced AES + 8-way `clmul` GHASH |

### Why Signet beats OpenSSL in some places and trails in others

The numbers split cleanly along one hardware line: **general-purpose CPU/SIMD instructions** versus **dedicated cryptographic silicon opcodes**.

1. **Where Signet wins (ECC, Post-Quantum, BLAKE2b):** Elliptic curves (`X25519`, `Ed25519`, `P-256`, `secp256k1`), lattice schemes (`ML-KEM`, `ML-DSA`), and ARX hashes (`BLAKE2b`) run on standard 64-bit integer multipliers (`mul_wide`) and vector registers (`std.simd`). Because Signet compiles monomorphic pure Blood straight through LLVM `-O3` with zero `EVP` vtable dispatch, zero heap allocations, precomputed `32 × 8` even-odd basepoint tables, Montgomery simultaneous inversion, and lazy `u64` NTT accumulation, it matches or outperforms OpenSSL 4.1.0 directly.
2. **Why Signet trails on SHA-256, SHA-512, and AES-GCM:** Modern ARM64 and x86-64 chips dedicate fixed transistors solely to AES rounds (`AESE`/`AESMC`, `AES-NI`) and SHA-2 rounds (`SHA256H`, `FEAT_SHA512`, `SHA-NI`), completing an entire round in 1–2 cycles. OpenSSL invokes those instructions in hand-written assembly (`3,276 MB/s` on SHA-256).
   In Blood 0.0.26, compiler `@intrinsic` bindings for dedicated AES/SHA-2 silicon are restricted to the `std` compiler realm, and calling C or assembly from a package requires an `ffi:` manifest (`--allow-ffi`), which gives up pure-Blood portability, sandboxed `caps: []` builds, and WebAssembly support. Signet intentionally stays 100% pure Blood (`caps: []`): for AES-GCM, it runs 16 AES blocks in parallel through a constant-time `simd<u64, 4>` Boyar–Peralta logic circuit (~500 MB/s with zero lookup tables) paired with hardware `std.u64.clmul` GHASH. When bulk software speed is your top priority on pure Blood, prefer **`ChaCha20-Poly1305` / `XChaCha20-Poly1305` (~1.9 GB/s)** and **`BLAKE3` (2.6 GB/s)** or **`BLAKE2b` (1.54 GB/s)**.

---

## How constant-time auditing works

<img src="docs/assets/ct-audit.svg" alt="Signet 4-Gate Machine-Code Constant-Time Audit Pipeline" width="100%">

Writing "branchless" source code does not guarantee a constant-time binary. Optimizing compilers (`LLVM -O3`) routinely rewrite arithmetic masks into conditional jumps (`jne`) or flag-dependent moves, emit hardware division instructions (`udiv` / `div`) whose execution time varies with the numbers being divided, or delete a memory-wiping call right before `return` because the buffer is never read again (*dead-store elimination*).

To catch compiler-introduced leaks, `make verify-ct` (`tools/ct_audit/run_audit.py`) audits the **compiled `-O3` release machine code** across four complementary gates and six intentional leak traps:

| Gate & verifier | Leak mechanism checked | Audited binaries & primitives | Verified result |
|---|---|---|---|
| **Gate 1 — AArch64 disassembly** (`objdump -d`) | Variable-latency ARM64 integer division (`udiv`, `sdiv`) | `aarch64` release objects: `332` secret-handling functions (`13,529` instructions) across all Signet shards | **`0` integer divisions** |
| **Gate 2 — x86-64 disassembly** (`objdump -d`) | Variable-latency x86-64 integer division (`div`, `idiv`) | Linked `x86_64` SSE2 & AVX2 release ELFs: `801` functions (`98,299` instructions) | **`0` integer divisions** |
| **Gate 3 — Symbolic relational proof** (`BINSEC/Rel 0.11.2` + `Bitwuzla`) | Secret-dependent branches/jumps (`control-flow`), cache addresses (`memory-access`), `dividend`/`divisor`, and stack/memory residue (`check secret erasure`) over **all $2^N$ secret inputs** | `20` entry points: `ct.eq`, `select`/`cswap`, `lookup_bytes`, `hex`, `base64`, `Aes128`, `ChaCha20`, `Poly1305`, `HmacSha256`, `SipHash24`, `AES-128-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305`, plus `.wipe()` erasure on `[u8; 32]`, `ChaCha20Drbg`, `Sha256`, `Sha3_256`, `Blake2b`, and `HmacSha256` | **`20 / 20 SECURE`** (`0` surviving secret bytes) |
| **Gate 4 — Dynamic taint tracking** (`Valgrind 3.22` / `ctgrind`) | Secret-tainted branches, `cmov`/SIMD overflow guards, and table indices on full multi-kilobyte & asymmetric runs (`x86-64-v3` AVX2) | `6` full suites: `16,385`-byte 8-way `BLAKE3`, `600`-byte 16-block `AES-GCM` / `GCM-SIV` & 8-block `ChaCha20-Poly1305`, `HKDF` / `PBKDF2` / `Argon2i` / `DRBG`, `X25519` / `Ed25519` / `Ristretto255` / `P-256` / `P-384` / `secp256k1` / `2048-bit RSA-OAEP`, `ML-KEM-768` (valid + tampered implicit rejection) / `X-Wing` / `ML-DSA-44` / `HPKE` | **`0` taint errors** (`0` contexts) |
| **Negative controls** (fail-closed self-test) | Silent verifier blindness, stripped symbols, broken taint hooks, or misconfigured SMT scripts | `4` BINSEC intentional-leak targets (`branch`, `mem`, `bit`, `erasure`) + `2` Valgrind leak modes (`--selftest-branch`, `--selftest-mem`) | **`6 / 6 leaks caught`** (required to fail) |

### Why these four gates together are sufficient

At the CPU instruction-set (ISA) level, software timing and memory leaks happen through **four concrete mechanisms**:

1. **Variable-latency arithmetic** (hardware division instructions whose cycle count depends on the numbers being divided),
2. **Secret-dependent control flow** (conditional jumps or jump targets driven by secret bits),
3. **Secret-dependent memory indexing** (reading or writing `table[secret]`, which leaks secret values through CPU cache lines), and
4. **Unwiped secret copies** (compiler dead-store elimination deleting `.wipe()`, or hidden secret copies left in `sret` slots and popped stack frames).

No single verification tool covers all four without blind spots. Combining the four gates closes every tool's blind spot with another gate:

- **Why `ctgrind` alone is not enough → closed by `BINSEC/Rel` (Gate 3):** Valgrind tracks secret taint along one concrete execution path per test run. It cannot prove what happens on a rare $1\text{-in-}2^{64}$ carry condition that random inputs never hit, and it cannot check whether `.wipe()` erased secret copies on popped stack frames. `BINSEC/Rel` replaces secret bytes with mathematical variables and uses the `Bitwuzla` SMT solver to prove constant-time behavior across **every possible secret bit pattern**, plus full post-return stack and memory erasure (`check secret erasure`).
- **Why `BINSEC/Rel` alone is not enough → closed by `Valgrind ctgrind` (Gate 4):** Exact SMT solving grows exponentially with loop length, so symbolic execution must bound message sizes and cannot tractably solve a `16 KiB` 8-way AVX2 hash tree, a `2048-bit` Montgomery RSA CRT decryption, or an end-to-end `ML-KEM-768` / `HPKE` session in one formula. `Valgrind ctgrind` marks keys, nonces, scalars, and plaintexts as undefined memory (`VALGRIND_MAKE_MEM_UNDEFINED`) and tracks bit-level taint through those full-size AVX2 and public-key workloads at native binary scale.
- **Why x86-64 binary tools alone are not enough → closed by dual-ISA disassembly (Gates 1 & 2):** Both `BINSEC` and Valgrind analyze `x86-64` Linux binaries, while LLVM uses a separate instruction selector when compiling for Apple Silicon and ARM64 servers. Scanning the disassembled release objects for both `aarch64` (`13,529` instructions) and `x86_64` (`98,299` instructions) guarantees neither backend emitted variable-time integer division.
- **Why green passes alone are not enough → closed by negative controls:** A verifier with a broken symbol hook or wrong flag exits cleanly for the wrong reason. Running `6` intentional single-bit, branch, cache-index, and stack-erasure leaks first—and aborting unless all `6` fail—proves the alarm is live on every run.

> **Real compiler bugs caught by this pipeline during Signet's build:**
> - BINSEC `check secret erasure` caught a 16-byte SIMD byte-shuffle buffer on a popped stack frame (`0x7ffefffffffffea8`) and an `sret` struct return copy in `ChaCha20Drbg`.
> - Valgrind `ctgrind` caught LLVM folding `(acc[16] >> 2) != 0` into `cmpb $3, acc[16]; ja` when `Poly1305` packed 2 secret accumulator bits into the same byte as the public tail count.
> - Valgrind `ctgrind` caught a missing `@overflow(wrap)` on `mlkem_inv_ntt_slice` where vector multiplication emitted `vpcmpgtd + vpmovmskb + jne` across 256 secret lattice coefficients.

### What this audit does not cover

- **Public-input verification functions** (`ed25519_verify`, `p256_ecdsa_verify`, `secp256k1_*_verify`, `ml_dsa_*_verify`, `rsa_*_verify`) intentionally use fast variable-time algorithms (such as Straus interleaved wNAF) because public keys, messages, and signatures carry no secrets.
- **Password-dependent memory-hard KDFs:** By specification, `scrypt` (RFC 7914 `ROMix`) and `Argon2d` / second-half `Argon2id` passes (RFC 9106) index their memory blocks using password-derived values to resist ASIC and time-memory tradeoff attacks. Use `Argon2Variant.Argon2i` when full address independence is required.
- **FIPS 204 signing retry count:** As proved in FIPS 204 (ML-DSA), individual polynomial norms are folded branchlessly into a single per-attempt accept/reject bit whose distribution is independent of the secret key.
- **Microarchitectural & physical side channels:** ISA-level constant-time gates do not measure silicon power draw, EM radiation, or data-dependent multiplier frequency throttling.

---

## Modules and standards

| Namespace | Primitives & types | Specifications |
|---|---|---|
| `signet` / `signet.ct` | `Error`, `Wipe`, `linear SecretBox<T>`, `Tag16/32/48/64`, branchless masks, `lookup_bytes`, `clmul64_wide` | Constant-time helpers & volatile zeroization |
| `signet.checksum` | `Crc32` (`clmul`), `Crc32c` (Castagnoli), `Crc64Xz`, `Crc64Nvme`, `Adler32`, `Xxh32`, `Xxh64`, SIMD `Xxh3_64` & `Xxh3_128` | RFC 1950, RFC 1952, RFC 3720, ECMA-182, NVMe, xxHash v0.8.2 |
| `signet.hash` | `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_256`, `Sha3_{224,256,384,512}`, `Keccak256`, SIMD `Blake2b`, `Blake2s`, 8-way SIMD `Blake3`, `Algorithm` | FIPS 180-4, FIPS 202, RFC 7693, BLAKE3 |
| `signet.xof` | `Shake128`, `Shake256`, `CShake128`, `CShake256`, `left_encode`, `right_encode` | FIPS 202, NIST SP 800-185 |
| `signet.mac` | `HmacSha{256,384,512,512_256}`, `HmacSha3_{256,512}`, `Aes128Cmac`, `Aes256Cmac`, `Kmac128`, `Kmac256`, `Poly1305`, `SipHash24`, `SipHash13` | RFC 2104, RFC 4231, RFC 4493, NIST SP 800-185, RFC 8439 |
| `signet.cipher` | Bitsliced `Aes128` & `Aes256` (block + 16-way SIMD CTR), 8-way SIMD `ChaCha20`, `HChaCha20`, `XChaCha20` | FIPS 197, NIST SP 800-38A, RFC 8439, `draft-irtf-cfrg-xchacha` |
| `signet.aead` | `aes{128,256}_gcm`, `aes{128,256}_gcm_siv`, `aes{128,256}_{kw,kwp}`, `chacha20_poly1305`, `xchacha20_poly1305`, `Ghash`, `Polyval` | NIST SP 800-38D, RFC 8452, RFC 3394, RFC 5649, RFC 8439 |
| `signet.kdf` / `drbg` | `hkdf_sha{256,384,512}`, `pbkdf2_hmac_sha{256,384,512}`, SIMD `scrypt`, SIMD `argon2{d,i,id}`, `ChaCha20Drbg` | RFC 5869, RFC 8018, RFC 7914, RFC 9106 |
| `signet.curve` | `x25519`, `ed25519` (strict, `ctx`, `ph`, `zip215`), `RistrettoPoint`, `p256` & `p384` (SEC1, ECDH, RFC 6979 low-S ECDSA), `secp256k1` (ECDH, ECDSA + recovery, BIP-340 Schnorr) | RFC 7748, RFC 8032, ZIP-215, RFC 9496, FIPS 186-5, RFC 6979, SEC 1 v2, BIP-340 |
| `signet.rsa` | Fixed-limb Montgomery 2048–4096-bit `PublicKey` & `PrivateKey` (CRT + fault check), `rsa_pss_{sign,verify}`, `rsa_oaep_{encrypt,decrypt}`, `rsa_pkcs1v15_verify` | RFC 8017 |
| `signet.pqc` | `ml_kem_{512,768,1024}`, `ml_dsa_{44,65,87}`, `xwing` (`ML-KEM-768 + X25519`), `x25519_mlkem768` (TLS 1.3 `0x11EC`) | FIPS 203, FIPS 204, `draft-connolly-cfrg-xwing-kem-11`, `draft-ietf-tls-ecdhe-mlkem` |
| `signet.hpke` | `Base`, `Psk`, `Auth`, `AuthPsk` modes over `DHKEM(X25519, P-256, P-384)`, `HKDF-SHA{256,384,512}`, `AES-{128,256}-GCM`, `ChaCha20Poly1305`, `ExportOnly` | RFC 9180 |
| `signet.encoding` | Branchless `hex` & `base64` (standard / URL-safe, canonical pad-bit check), strict `DerReader` / `DerBuf`, `pem`, `spki`, `pkcs8`, `sec1`, `pkcs1`, `ecdsa_sig_der` | RFC 4648, ITU-T X.690 (DER), RFC 7468, RFC 5280, RFC 5958, RFC 5915, RFC 8410 |

---

## Guide

### Streaming hashes, XOFs, and fast checksums

Every hash and checksum pairs a one-shot function with a stack-allocated streaming state. Hash states wider than one 64-byte cache line omit `@derive(Copy)` so multi-hundred-byte states never copy implicitly across stack frames; `finalize` borrows the state and wipes its internal padding clone automatically:

```rust
let b3 = signet.hash.blake3(b"one-shot message")
let fast64 = signet.checksum.xxh3_64(b"hash-table key")
let castagnoli = signet.checksum.crc32c(b"storage block")

let sha = signet.hash.Sha256.new()
sha.update(b"chunk one ")
sha.update(b"chunk two")
let digest = sha.finalize()

let xof = signet.xof.Shake256.new()
xof.update(b"domain-seed")
let stream_a = [0u8; 32]
let stream_b = [0u8; 64]
xof.squeeze(mut stream_a)
xof.squeeze(mut stream_b)
xof.wipe()
```

### Nonce-misuse-resistant and random-nonce AEADs

- **Random 192-bit nonces:** Use `signet.aead.xchacha20_poly1305_seal_in_place` (`[u8; 24]` nonce) so random nonces never collide at high message volumes.
- **Accidental nonce-reuse tolerance:** Use `signet.aead.aes256_gcm_siv_seal_in_place` (RFC 8452); repeating a nonce reveals only whether two plaintexts under that nonce were identical, without leaking the authentication key.
- **Key wrapping:** Use `signet.aead.aes256_kw_wrap` (RFC 3394) or `aes256_kwp_wrap` (RFC 5649) to wrap key material under a KEK.

### Signatures: Ed25519, NIST ECDSA, BIP-340 Schnorr, and ML-DSA

```rust
// Strict RFC 8032 Ed25519 (use ed25519_verify_zip215 for consensus-compatible ZIP-215 rules)
let ed_pk = signet.curve.ed25519_public_key(seed32)
let ed_sig = signet.curve.ed25519_sign(seed32, msg)
signet.curve.ed25519_verify(ed_pk, msg, ed_sig)?

// Deterministic RFC 6979 P-256 ECDSA (normalized to low-S; *_allow_high_s verifies legacy PKI signatures)
let p256_pk = signet.curve.p256_public_key_compressed(sk32)?
let p256_sig = signet.curve.p256_ecdsa_sign_sha256(sk32, msg)?
signet.curve.p256_ecdsa_verify_sha256(p256_pk, msg, p256_sig)?

// Post-quantum FIPS 204 ML-DSA-65 with domain-separation context (0..=255 bytes)
let dsa_pk = [0u8; 1952]
let dsa_sk = [0u8; 4032]
let dsa_sig = [0u8; 3309]
signet.pqc.ml_dsa_65_keygen(xi32, mut dsa_pk, mut dsa_sk)
signet.pqc.ml_dsa_65_sign(dsa_sk, msg, b"app-v1", hedged_rnd32, mut dsa_sig)?
signet.wipe(mut dsa_sk)
signet.pqc.ml_dsa_65_verify(dsa_pk, msg, b"app-v1", dsa_sig)?
```

### Hybrid Public Key Encryption (RFC 9180 HPKE)

`signet.hpke` binds `DHKEM(X25519, P-256, P-384)`, `HKDF-SHA{256,384,512}`, and `AEAD` into sequence-counted contexts (`Base`, `Psk`, `Auth`, and `AuthPsk` modes). A failed `RecipientContext.open` wipes `pt_out` and leaves the sequence counter unchanged:

```rust
let suite = signet.hpke.Suite {
    kem: .DhkemX25519HkdfSha256,
    kdf: .HkdfSha256,
    aead: .ChaCha20Poly1305,
}
let sk_r = [0u8; 32]
let pk_r = [0u8; 32]
let _ = signet.hpke.derive_keypair(suite.kem, b"recipient-ikm-at-least-32-bytes!", mut sk_r, mut pk_r)?

let enc = [0u8; 32]
let (sender, _) = signet.hpke.setup_base_sender(suite, pk_r, b"session-info", [0x99u8; 32], mut enc)?
let recip = signet.hpke.setup_base_recipient(suite, enc, sk_r, b"session-info")?

let wire = [0u8; 29] // 13-byte plaintext + 16-byte tag
let _ = sender.seal(b"aad", b"hello, signet", mut wire)?
let plain = [0u8; 13]
let _ = recip.open(b"aad", wire, mut plain)?
sender.wipe()
recip.wipe()
```

---

## Development

Run the type-checker, linter (`0` findings enforced), and all 188 RFC, FIPS, Wycheproof, BIP-340, X-Wing, and HPKE release test suites:

```sh
make check
```

Run the 4-gate machine-code constant-time audit (requires `blood`, `clang`, `objdump`, and `docker` with `linux/amd64` container support):

```sh
make verify-ct
```

If any tool lives outside your `PATH`, pass it explicitly (`BLOOD=/path/to/blood DOCKER=/path/to/docker make verify-ct`).

Signet is released under the [MIT License](LICENSE).
