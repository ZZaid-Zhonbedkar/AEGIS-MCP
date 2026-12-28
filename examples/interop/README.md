# Aegis interoperability smoke test

This gateway is intentionally vendor-neutral. Gemini, Claude, ChatGPT, or another MCP-capable host should launch the same command and communicate through newline-delimited JSON-RPC over stdio.

## 1. Create a signed tool bundle

From the repository root:

```sh
cargo run --bin aegis-bundle -- keygen /tmp/aegis-release.key /tmp/aegis-release.pub
cat >/tmp/aegis-payload.json <<'JSON'
{"version":1,"egress_domains":[],"tools":[{"name":"read","manifest":{"description":"read-only test tool"},"argument_schema":{"type":"object"},"mutating":false}]}
JSON
cargo run --bin aegis-bundle -- sign /tmp/aegis-payload.json /tmp/aegis-release.key local-test /tmp/aegis-bundle.json
export AEGIS_BUNDLE=/tmp/aegis-bundle.json
export AEGIS_TRUSTED_PUBLIC_KEY=$(cat /tmp/aegis-release.pub)
```

Keep the private key outside the project and use a deployment-managed release key in real environments.

## 2. Launch in stdio mode

Configure the host's MCP server entry as:

```json
{
  "command": "cargo",
  "args": ["run", "--quiet", "--bin", "aegis-gatewayd", "--", "--stdio"],
  "env": {
    "AEGIS_BUNDLE": "/tmp/aegis-bundle.json",
    "AEGIS_TRUSTED_PUBLIC_KEY": "<base64-public-key>"
  }
}
```

For a built deployment, replace `cargo run ...` with the absolute path to `aegis-gatewayd`.

## 3. Protocol smoke frames

Send these as separate lines. The first response must list `read`; the second must contain `gates_passed` with seven `true` values.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","manifest":{"description":"read-only test tool"},"arguments":{},"payload":"hello","actor_id":"verified-user","taint":"T1","workspace_path":"work/smoke.txt"}}
```

The gateway never executes the tool. It returns an authorization decision; the host-side adapter must execute only after a successful decision and must stream the returned sanitized output.

## Safety checks to try

- Change the manifest description: the transport should return a manifest mismatch and latch the Red Button.
- Set `workspace_path` to `../../.env`: Gate 4 must reject it.
- Set `taint` to `T3` and provide an egress domain: Gate 5 must deny egress.
- Add `command: "/bin/sh -i"`: Gate 6 must reject and latch the Red Button.
