#!/usr/bin/env bash
set -euo pipefail

: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH must be set for reproducible packaging}"
out_dir="${OUT_DIR:-dist}"
rm -rf "$out_dir"
mkdir -p "$out_dir/stage"

cargo build --release --locked --bin aegis-gatewayd
install -m 0755 target/release/aegis-gatewayd "$out_dir/stage/aegis-gatewayd"
install -m 0644 LICENSE README.md "$out_dir/stage/"

tar_name="aegis-mcp-${TARGET_TRIPLE:-$(rustc -vV | sed -n 's/^host: //p')}.tar.gz"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -cf - -C "$out_dir/stage" aegis-gatewayd LICENSE README.md | gzip -n > "$out_dir/$tar_name"
sha256sum "$out_dir/$tar_name" > "$out_dir/$tar_name.sha256"
printf 'created %s\n' "$out_dir/$tar_name"
