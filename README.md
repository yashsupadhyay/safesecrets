# SafeSecret Phase 1

Phase 1 establishes the cryptographic foundation and one-time master-key workflow.
The application never persists the master key.

## Implemented

- 256-bit master-key generation from the operating-system CSPRNG
- Bech32m key encoding with the `sskey` human-readable prefix
- HKDF-SHA-256 per-record key derivation
- XChaCha20-Poly1305 authenticated encryption
- authenticated vault ID and record ID
- zeroization wrappers for master keys, derived keys, and decrypted data
- wrong-key and ciphertext-tampering tests
- small CLI with `init` and `verify-key`

## Not yet implemented

- vault header and authentication verifier persistence
- encrypted secret-name index
- `put`, `get`, `list`, and `delete`
- atomic cross-platform storage and file locking
- Windows ACL and Unix permission enforcement
- PyO3 bindings

## Run

```bash
cargo test --workspace
cargo run -p safesecret -- init
cargo run -p safesecret -- verify-key
```

## Security notes

The generated key is intentionally never stored by SafeSecret. Loss of the key means
permanent data loss. Do not pass master keys or secrets as command-line arguments or
ordinary environment variables.
