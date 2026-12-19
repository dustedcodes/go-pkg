#!/usr/bin/env bash
# PreToolUse (Antigravity and Claude Code): enforce repository safety guards —
# block edits to generated release notes, .env/.envrc access and env dumps, and
# manual release tagging/bumping; require human confirmation before editing
# agent guardrail configs.
set -euo pipefail

input=$(cat)
is_agy=$(jq -r 'if .toolCall != null or .hookEventName != null then "1" else "" end' <<<"$input")
tool=$(jq -r '.toolCall.name // .tool_name // empty' <<<"$input")
root="$(cd "$(dirname "$0")/../.." && pwd)"

# shellcheck source=scripts/hooks/lib.sh
. "$root/scripts/hooks/lib.sh"

allow() {
  if [[ -n "$is_agy" ]]; then
    printf '{}\n'
  fi
  exit 0
}

deny() {
  if [[ -n "$is_agy" ]]; then
    jq -n --arg r "$1" '{decision: "deny", reason: $r}'
  else
    jq -n --arg r "$1" '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: $r}}'
  fi
  exit 0
}

ask() {
  if [[ -n "$is_agy" ]]; then
    jq -n --arg r "$1" '{decision: "force_ask", reason: $r}'
  else
    jq -n --arg r "$1" '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: $r}}'
  fi
  exit 0
}

extract_path() {
  jq -r '.toolCall.args.Path // .toolCall.args.AbsolutePath // .toolCall.args.TargetFile // .tool_input.file_path // .tool_input.path // empty' <<<"$input"
}

check_secret_path() {
  local path="$1"
  local rel="$2"
  local raw_base="${path##*/}"
  local rel_base="${rel##*/}"
  if is_env_file "$raw_base" || is_env_file "$rel_base"; then
    deny "Accessing $raw_base is blocked by repository policy (it may contain secrets)."
  fi
}

case "$tool" in
  read_file | view_file | Read | Grep | Glob)
    path=$(extract_path)
    if [[ -n "$path" ]]; then
      rel=$(canonicalize_rel "$root" "$path")
      check_secret_path "$path" "$rel"
    fi
    ;;
  write_file | write_to_file | edit_file | replace_file_content | multi_replace_file_content | Write | Edit | MultiEdit)
    path=$(extract_path)
    rel=$(canonicalize_rel "$root" "$path")
    base="${rel##*/}"
    check_secret_path "$path" "$rel"
    if [[ "$base" == "RELEASE_NOTES.md" ]]; then
      deny "RELEASE_NOTES.md is generated automatically by Cocogitto in CI; never edit it by hand."
    fi
    if is_guard_file "$rel"; then
      ask "Editing agent guardrail/hook config ($rel); confirm this does not weaken repository protections."
    fi
    ;;
  run_command | Bash)
    cmd=$(jq -r '.toolCall.args.CommandLine // .tool_input.command // empty' <<<"$input")
    if cmd_has_forbidden "$cmd" 'git([[:space:]]+-C[[:space:]]+[^[:space:]]+)*[[:space:]]+tag([[:space:]]|$)'; then
      deny "Version tags are created automatically by Cocogitto in CI; never run 'git tag' by hand."
    fi
    if cmd_has_forbidden "$cmd" 'cog[[:space:]]+bump([[:space:]]|$)'; then
      deny "Releases are bumped automatically by Cocogitto in CI; never run 'cog bump' by hand."
    fi
    if cmd_has_env_access "$cmd"; then
      deny "Accessing .env/.envrc or dumping environment variables via shell commands is blocked by repository policy (they may contain secrets)."
    fi
    ;;
esac

allow
