#!/usr/bin/env bash
# Local equivalent of the CI checks in .github/workflows/build.yml.
set -euo pipefail
cd "$(dirname "$0")"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  export GOFLAGS="${GOFLAGS:+${GOFLAGS} }-buildvcs=false"
fi

go mod tidy
go mod verify
go build ./...
go vet ./...
go test -race -count=1 -cover ./...
GODEBUG=fips140=only go test -count=1 ./...
golangci-lint fmt --diff
golangci-lint run ./...

# Validate shell scripts and agent harness configs.
shell_scripts=(build.sh scripts/hooks/*.sh)
bash -n "${shell_scripts[@]}"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -x "${shell_scripts[@]}"
fi
if command -v jq >/dev/null 2>&1; then
  jq empty .claude/settings.json .agents/skills.json .agents/hooks.json .mcp.json
  ./scripts/hooks/test-hooks.sh
fi
# Antigravity truncates workspace rule files at 24,000 bytes.
while IFS= read -r agents_file; do
  [[ -z "$agents_file" ]] && continue
  agents_bytes=$(wc -c <"$agents_file" | tr -d '[:space:]')
  if ((agents_bytes > 24000)); then
    echo "error: ${agents_file} is ${agents_bytes} bytes (limit is 24000 bytes so Antigravity does not truncate it)." >&2
    exit 1
  fi
done < <(find . -maxdepth 4 -name AGENTS.md -not -path './.git/*' | sort)

# Vulnerability check (CI: Vulnerability Check job).
if command -v govulncheck >/dev/null 2>&1; then
  govulncheck ./...
else
  go run golang.org/x/vuln/cmd/govulncheck@latest ./...
fi
