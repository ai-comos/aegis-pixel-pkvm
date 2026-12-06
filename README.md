# aegis-pixel-pkvm

Rust `no_std` protected Microdroid pVM enclave payload (`libaegis_payload.so`) for the **Google Pixel 10 Pro** (`pKVM`), implementing CNSA 2.0 Category 5 post-quantum cryptography over `AF_VSOCK` (`port 50001`).

## Architecture & Security Guarantees

* **Protected Microdroid Enclave:** Built for `aarch64-linux-android` with `0x4000` (`16 KB`) ELF `LOAD` segment alignment and minimal dynamic linking (`libc.so`, `libdl.so`).
* **Secretkeeper-Backed Identity:** Derives the root seed via `AVmPayload_getVmInstanceSecret` (`libvm_payload.so`) so `ML-DSA-87` and `ML-KEM-1024` identities persist across reboots while ephemeral/secret buffers are zeroized on completion or shutdown.
* **CNSA 2.0 Primitives:**
  * `ML-DSA-87` (`2592B` public key, `4627B` signature) for signing, verification, and challenge-bound freshness quotes (`SEALED_QUOTE_V1`).
  * `ML-KEM-1024` (`1568B` encapsulation/ciphertext, `32B` shared secret) for key encapsulation, decapsulation, and signed KEM bundles.
* **Framed `AF_VSOCK` Protocol (`port 50001`):** Uses `AGPQ` response framing and operations (`OP_PUBKEY`, `OP_SIGN`, `OP_VERIFY`, `OP_KEM_BUNDLE`, `OP_KEM_ENCAPS`, `OP_KEM_DECAPS`, `OP_ATTEST`, `OP_QUIT`).

## Verification & Artifacts

* See `VERIFIED_PKVM_MANIFEST.txt` for the `2026-12-06T11:51:00Z` SHA-256 checksums, `0x4000` (`16 KB`) ELF segment layout, and APK verification records.
* Compiled release binaries (`libaegis_payload.so` / `app-debug-v3.apk`) are published via GitHub Releases rather than committed directly in the source tree.

## Status & IP Notice

* Verified hardware prototype / `v1` baseline; not a formal FIPS 140-3 validated module.
* Part of the **Aegis Sovereign** stack (`aegissovereign.io` / `@aegissovereign-ai`), developed by Andrew Nguyen (Orion Vaytris) — **Aegis Sovereign Pty Ltd** (Australia), Australian Provisional Patent Application No. `2026904043` (priority date 4 December 2026).

## Related aegis-avf-app Repositories

* **`ai-comos/aegis-sovereign-architecture`** — Dual-plane deterministic safety runtime specification, 64-byte cache-aligned gate ABI (`omega_gate_abi.hpp`), formal invariants (`FORMAL_INVARIANTS.md`), and standalone WORM ledger verifier (`verify_worm_chain.py`).
* **`ai-comos/aegis-pixel-pkvm`** — Rust `no_std` protected Microdroid pVM enclave payload (`libaegis_payload.so`) for Google Pixel 10 Pro using CNSA 2.0 `ML-DSA-87` and `ML-KEM-1024`, Secretkeeper-derived instance secrets, 16 KB ELF alignment, and `VERIFIED_PKVM_MANIFEST.txt`.
* **`ai-comos/aegis-avf-app`** — Android Virtualization Framework (AVF) host application (`MainActivity.java`) booting a protected Microdroid pVM (`DEBUG_LEVEL_NONE`) over `AF_VSOCK` (`port 50001`) to request and verify `SEALED_QUOTE_V1` freshness quotes.

Website: [aegissovereign.io](https://aegissovereign.io/) | Channel: [@aegissovereign-ai](https://youtube.com/@aegissovereign-ai)
