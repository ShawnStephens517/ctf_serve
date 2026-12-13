# Post-quantum HTTPS

`--tls` serves HTTPS next to HTTP (default port 8443, `--tls-port` to change).
Add `--no-http` to serve only HTTPS. With `--upload` (loot build) the upload
listener uses TLS too, so the token is no longer sent in clear text.

## Policy

| Setting | Value |
|---|---|
| TLS version | 1.3 only |
| Key exchange | hybrid post-quantum only: `SecP384r1MLKEM1024`, `X25519MLKEM768` |
| `--tls-strict` | only `SecP384r1MLKEM1024` (P-384 + ML-KEM-1024, CNSA 2.0 style) |
| Classical-only groups (X25519, P-256, P-384) | rejected |
| Certificate | ECDSA P-384, self-signed in memory, or `--cert/--key` |

The SHA-256 fingerprint of the certificate is printed at start so clients can
pin it, for example `curl --pinnedpubkey` or checking the browser warning.

## Limits you should know

- **Client support.** Clients need a post-quantum group. Current browsers
  (Chrome, Firefox, Edge, Safari) offer `X25519MLKEM768`. curl/OpenSSL older
  than 3.5 cannot connect at all. That is intentional. With `--tls-strict` most
  browsers will fail because they do not offer `SecP384r1MLKEM1024`.
- **Signatures are still classical** (see [PQ-SIGNATURES-RESEARCH.md](PQ-SIGNATURES-RESEARCH.md)).
  Go has no ML-DSA certificates yet, so
  the certificate signature is ECDSA P-384. Harvest-now-decrypt-later (the
  main threat) is covered by the key exchange; an attacker with a quantum
  computer could forge the signature only at connection time.
- **Pure ML-KEM-1024** is not available in Go's `crypto/tls`, so strict mode
  uses the P-384 hybrid.
- **Cipher suite.** Go does not let you restrict TLS 1.3 cipher suites. It
  uses AES-256-GCM, AES-128-GCM or ChaCha20 depending on the client and CPU.
- **Group order.** Go ignores the order of the configured groups, so the list
  works as an allow-list.
- The TLS code lives in `internal/tlsconf` behind the `Provider` interface so
  it can be replaced (for ML-DSA, or a Rust port) without touching the server.
