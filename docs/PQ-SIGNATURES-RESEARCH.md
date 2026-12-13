# Research: ML-DSA certificates and a Rust port (findings only, 2026-12)

Question from plan_v2 Phase D: should ctf_serve move to ML-DSA certificates, or
to Rust? Short answer: **not yet for either.** Revisit when Go ships a public
`crypto/mldsa` and `crypto/x509` support. Nothing here was implemented.

## ML-DSA (FIPS 204) in Go

- Go 1.26.12 (this repo's toolchain) has an **internal** ML-DSA under
  `crypto/internal/fips140/mldsa` only. The public `crypto/tls` code says so
  directly: "ML-DSA is not available in Go 1.26" (`crypto/tls/policy.go`).
- Go tip documents a public [`crypto/mldsa`](https://tip.golang.org/src/crypto/mldsa/mldsa.go?m=text)
  package (ML-DSA-44/65/87, `GenerateKey`, `NewPrivateKey`, `NewPublicKey`,
  `Verify`, `Options.Context`). Its page says nothing about x509 or TLS. Treat
  the Go release that ships it as unconfirmed (probably the one after 1.26).
- The standards are still moving: IETF drafts for
  [ML-DSA in X.509](https://datatracker.ietf.org/doc/draft-ietf-lamps-dilithium-certificates/13/)
  and [ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/06/)
  were still drafts when checked.
- Even with Go support, the **client** must accept ML-DSA certificates.
  Browsers and OpenSSL-based tools (curl, wget) were not shipping this by
  default, and CTF targets run old tools. Same compatibility trap as
  `--tls-strict` today.

Why it matters little now: the real threat (harvest now, decrypt later) is
already covered by the hybrid ML-KEM key exchange. A forged signature needs a
quantum computer at connection time. Meanwhile the self-signed certificate is
pinned by fingerprint, which does not depend on the signature algorithm.

**Plan when ready:** add an `mldsa` implementation of `tlsconf.Provider`
behind a flag (`--tls-sig mldsa`), keep ECDSA P-384 as default, add a test
with a Go client, and re-check the 15 MB cap (ML-DSA adds roughly tens of KB).
No server code changes are needed because of the `Provider` interface.

**Release signing** is a separate question: Sigstore/cosign uses ECDSA today.
When cosign supports ML-DSA, switching is a workflow change only.

## Rust port

- Size: a Rust static binary with `opt-level="z"`, LTO, `panic=abort`, strip
  is typically 1-3 MB for a server like this, well under the 15 MB cap (Go is
  9.2 MB now). Real gain, but not needed for the cap.
- Memory safety is a real benefit for a tool that parses hostile input
  (paths, ranges, zips). Go already gives memory safety; the remaining bugs
  are logic bugs (path traversal, auth), which Rust does not prevent.
- Cost: full rewrite of ~all Phases A-C (listing, auth, signed links, zip,
  loot, embedded TS frontend) and the test and fuzz suites, plus a TLS stack.
  `rustls` has hybrid ML-KEM support, which is the closest equivalent of
  today's Go setup, but it pulls in several crates, which grows the supply
  chain this release work is trying to shrink (Go: one dependency).
- Reproducibility is comparable (`--remap-path-prefix`, `Cargo.lock`, pinned
  toolchain) but needs its own setup.

**Recommendation:** stay on Go. Revisit Rust only as a separate, smaller
experiment if a binary under about 3 MB becomes valuable (very constrained
targets), or as content ("same tool in Rust"). It would be a new repo or
`rust/` directory, not a port of this one.

## Triggers to re-check

1. A Go release with public `crypto/mldsa` and ML-DSA in `crypto/x509` and `crypto/tls`.
2. The two IETF drafts become RFCs.
3. Current curl/OpenSSL or major browsers accept ML-DSA server certificates.
