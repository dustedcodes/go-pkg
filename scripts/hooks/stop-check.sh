#!/usr/bin/env bash
# Stop (Claude Code and Antigravity): when the working tree has uncommitted Go
# or harness changes, run fast checks before finishing and send the agent back
# to fix any failure. A passing run is cached by working-tree diff fingerprint
# in .git/ so follow-up turns on an unchanged dirty tree exit immediately. The
# full suite is still ./build.sh.
set -euo pipefail

input=$(cat)
is_agy=$(jq -r 'if .continuationActive != null or .terminationReason != null or .hookEventName == "Stop" then "1" else "" end' <<<"$input")

allow_stop() {
  if [[ -n "$is_agy" ]]; then
    printf '{"decision":"stop"}\n'
  fi
  exit 0
}

block_stop() {
  local reason="$1"
  if [[ -n "$is_agy" ]]; then
    jq -n --arg r "$reason" '{decision: "continue", reason: $r}'
  else
    jq -n --arg r "$reason" '{decision: "block", reason: $r}'
  fi
  exit 0
}

# Never block twice in a row, and never override cancellations or errors.
if [[ -n "$is_agy" ]]; then
  [[ $(jq -r '.continuationActive // false' <<<"$input") == "true" ]] && allow_stop
  term=$(jq -r '.terminationReason // "NO_TOOL_CALL"' <<<"$input")
  [[ "$term" == "NO_TOOL_CALL" ]] || allow_stop
else
  [[ $(jq -r '.stop_hook_active // false' <<<"$input") == "true" ]] && allow_stop
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

# shellcheck source=scripts/hooks/lib.sh
. "$root/scripts/hooks/lib.sh"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  allow_stop
fi

watched=(
  '*.go' go.mod go.sum
  build.sh scripts/hooks .claude/settings.json .agents .mcp.json
  AGENTS.md '*/AGENTS.md'
)
all_changed=$(git status --porcelain -- "${watched[@]}" 2>/dev/null || true)
[[ -n "$all_changed" ]] || allow_stop

cache_file=$(git rev-parse --git-path agent-stop-check.ok 2>/dev/null || true)
fingerprint=$(stop_cache_fingerprint "$root" "$all_changed" "${watched[@]}")
if [[ -n "$cache_file" && -f "$cache_file" && "$(cat "$cache_file" 2>/dev/null || true)" == "$fingerprint" ]]; then
  allow_stop
fi

go_changed=$(git status --porcelain -- '*.go' go.mod go.sum 2>/dev/null || true)
harness_changed=$(git status --porcelain -- build.sh scripts/hooks .claude/settings.json .agents .mcp.json 2>/dev/null || true)
agents_md_changed=$(git status --porcelain -- AGENTS.md '*/AGENTS.md' 2>/dev/null || true)

if [[ -n "$go_changed" ]]; then
  if ! out=$({ go build ./... && go vet ./...; } 2>&1); then
    block_stop "go build/vet failed on the uncommitted changes; fix these before finishing:
$out"
  fi
  if command -v golangci-lint >/dev/null 2>&1; then
    if ! out=$(golangci-lint fmt --diff 2>&1); then
      block_stop "golangci-lint fmt --diff reported unformatted Go files; run 'golangci-lint fmt' before finishing:
$out"
    fi
  fi
  changed_pkgs=()
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    file="${line:3}"
    file="${file##* -> }"
    [[ "$file" == *.go && -f "$file" ]] || continue
    pkg="./$(dirname "$file")"
    pkg="${pkg#./.}"
    [[ -z "$pkg" ]] && pkg="."
    seen=0
    if ((${#changed_pkgs[@]} > 0)); then
      for existing in "${changed_pkgs[@]}"; do
        if [[ "$existing" == "$pkg" ]]; then
          seen=1
          break
        fi
      done
    fi
    if ((seen == 0)); then
      changed_pkgs+=("$pkg")
    fi
  done <<<"$go_changed"
  if ((${#changed_pkgs[@]} > 0)); then
    if ! out=$(go test -count=1 "${changed_pkgs[@]}" 2>&1); then
      block_stop "go test failed on modified Go packages (${changed_pkgs[*]}); fix these before finishing:
$out"
    fi
  fi
fi

if [[ -n "$harness_changed" ]]; then
  shell_scripts=(build.sh scripts/hooks/*.sh)
  if ! out=$(bash -n "${shell_scripts[@]}" 2>&1); then
    block_stop "bash syntax check failed on harness scripts:
$out"
  fi
  if command -v shellcheck >/dev/null 2>&1; then
    if ! out=$(shellcheck -x "${shell_scripts[@]}" 2>&1); then
      block_stop "shellcheck failed on harness scripts:
$out"
    fi
  fi
  if ! out=$(jq empty .claude/settings.json .agents/skills.json .agents/hooks.json .mcp.json 2>&1); then
    block_stop "JSON validation failed on agent harness configs:
$out"
  fi
  if ! out=$("$root/scripts/hooks/test-hooks.sh" 2>&1); then
    block_stop "hook test suite failed (scripts/hooks/test-hooks.sh):
$out"
  fi
fi

if [[ -n "$agents_md_changed" ]]; then
  while IFS= read -r agents_file; do
    [[ -z "$agents_file" ]] && continue
    agents_bytes=$(wc -c <"$agents_file" | tr -d '[:space:]')
    if ((agents_bytes > 24000)); then
      block_stop "${agents_file} is ${agents_bytes} bytes, exceeding Antigravity's 24,000-byte per-file rule cap; trim it before finishing."
    fi
  done < <(find . -maxdepth 4 -name AGENTS.md -not -path './.git/*' | sort)
fi

if [[ -n "$cache_file" ]]; then
  printf '%s\n' "$fingerprint" >"$cache_file" 2>/dev/null || true
fi

allow_stop
