# aegis-mcp

![Aegis-MCP logo](assets/logo.png)

Production-structured zero-trust AI security gateway components under the MIT license. Aegis composes seven fail-closed gates around MCP JSON-RPC: bounded ingress, provenance/taint, pinned-manifest firewall, CoW filesystem jail, default-deny egress, exploit scanning, and output/history sanitization.

## Build and verify

Requirements: Rust stable, CMake 3.16+, a C++20 compiler, and Python 3.11+. Run `make build`, `make test`, or `make demo`.

The Rust crate exposes the gateway primitives and an optional `sandbox-ffi` feature for linking the C++ static library. The default build uses a conservative path-validation fallback so unit tests remain portable. Linux deployments should provision cgroups v2 and seccomp profiles in the privileged launcher; the C ABI is in `sandbox/include/aegis_sandbox.h`.

The `aegis-gatewayd` binary provides a bounded newline-delimited JSON-RPC transport on `127.0.0.1:8765` by default. Set `AEGIS_BIND` to change the address. Set `AEGIS_ADMIN_TOKEN` to enable the authenticated `/tmp/aegis-red-button.sock` control channel; send `TOKEN RED_BUTTON` to latch the emergency stop. The daemon starts with zero enabled tools so a controller must pin manifests before serving calls.

For MCP hosts that launch local servers, use `aegis-gatewayd --stdio`. It reads one JSON-RPC request per line from stdin and writes exactly one response per line to stdout; diagnostics go to stderr. See [examples/interop/README.md](examples/interop/README.md) for the client-neutral setup and request contract.

Deployment controllers should use `config::SignedBundle`: it verifies an Ed25519 signature over a recursively canonicalized payload, checks the release key ID against a trusted keyring, rejects unsupported versions/algorithms, and constructs the gateway only after successful verification. A payload contains `version`, `egress_domains`, and explicit tool records with `manifest`, `argument_schema`, and `mutating` fields. Keep private signing keys outside the repository and rotate trusted release keys through an audited deployment mechanism.

`aegis-gatewayd` loads a bundle at startup when `AEGIS_BUNDLE=/path/to/bundle.json` and `AEGIS_TRUSTED_PUBLIC_KEY=<base64-ed25519-key>` are set. Any malformed, unsigned, tampered, or empty-manifest bundle aborts startup.

The runtime exposes a hash-chained `AuditLog` and atomic `GatewayMetrics` snapshot. Audit events record sequence, timestamp, actor identifier, decision, reason, and previous/event hashes; payloads, arguments, manifests, and secrets are intentionally excluded. Supervisors can export `AuditLog::jsonl()` and periodically require `verify_chain()` before accepting the stream.

Release workflow: `cargo run --bin aegis-bundle -- keygen release.key release.pub`, `keyring-add keyring.json release-2026 release.pub`, `sign payload.json release.key release-2026 bundle.json`, then `verify bundle.json keyring.json`. Rotate with a new key ID and `keyring-revoke` only after all deployments have consumed the replacement key.

## Red Button

`RedButton` latches on syscall violation, canary leak, manifest mismatch, or manual intervention. The deployment controller should connect SIGUSR2, `/tmp/aegis-red-button.sock`, and an authenticated admin endpoint to the same trigger, then revoke tokens/drop sockets, invoke the C++ controller, seal the history, and discard the overlay. The library intentionally does not expose an unauthenticated network admin listener.

## Security model

T0 is system policy, T1 verified user input, T2 RAG/web content, and T3 untrusted MCP content. T2/T3 provenance envelopes always lose instruction privilege. Manifests are hashed from canonical serialized JSON and checked for every call; mutating tools require an out-of-band HITL token. Review the policy file and pin tool manifests before production use.

