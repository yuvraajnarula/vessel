#!/usr/bin/env bash
# Phase 15.16 anti-rot checks. Unprivileged and isolated from real state.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}
# Snippets in the docs invoke `vessel` by name.
export PATH="$(dirname "$bin"):$PATH"

if [[ ! -x "$bin" ]]; then
    echo "meta: binary not found at $bin (run 'cargo build' first)" >&2
    exit 1
fi

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

root=$(mktemp -d)
trap '"$bin" daemon stop >/dev/null 2>&1 || true; rm -rf "$root"' EXIT
export VESSEL_ROOT="$root/root"
export XDG_DATA_HOME="$root/data"
export XDG_RUNTIME_DIR="$root/run"
export VESSEL_SOCKET="$root/run/vessel.sock"
export VESSELD_BIN=${VESSELD_BIN:-"$repo_root/target/debug/vesseld"}
export VESSEL_SHIM_BIN=${VESSEL_SHIM_BIN:-"$repo_root/target/debug/vessel-shim"}
export VESSEL_NO_IDLE=1
mkdir -p "$VESSEL_ROOT" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR"

# 1. Every command in `commands --json` appears in the guide's command map.
commands=$("$bin" commands --json)
guide=$("$bin" guide)
if jq -e '.commands | length > 0' >/dev/null 2>&1 <<<"$commands"; then
    missing=0
    while IFS= read -r name; do
        [[ -z "$name" ]] && continue
        if ! grep -Fq "\`$name\`" <<<"$guide"; then
            echo "  missing from guide command map: $name" >&2
            missing=$((missing + 1))
        fi
    done < <(jq -r 'def names: .name, (.subcommands[]? | names); .commands[] | names' <<<"$commands" | sort -u)
    if [[ $missing -eq 0 ]]; then
        pass "every command appears in the guide command map"
    else
        fail "$missing command(s) missing from the guide command map"
    fi
else
    fail "commands --json is empty or malformed"
fi

# 2. Every stable error code has an explain entry with all fields.
codes=$("$bin" guide --format json | jq -r '.error_codes[].code')
missing=0
for code in $codes; do
    entry=$("$bin" explain "$code" --json 2>/dev/null || true)
    if ! jq -e '.code and .cause and .fix and .example' >/dev/null 2>&1 <<<"$entry"; then
        echo "  missing/incomplete explain entry: $code" >&2
        missing=$((missing + 1))
    fi
done
if [[ $missing -eq 0 ]]; then
    pass "every error code has a complete explain entry"
else
    fail "$missing error code(s) missing an explanation"
fi

# 3. AGENTS.md line budget and CLAUDE.md import.
agents_lines=$(wc -l <"$repo_root/AGENTS.md")
if [[ $agents_lines -le 150 ]]; then
    pass "AGENTS.md stays within the 150-line budget ($agents_lines)"
else
    fail "AGENTS.md is $agents_lines lines (budget 150)"
fi
if grep -q '@AGENTS.md' "$repo_root/CLAUDE.md"; then
    pass "CLAUDE.md imports AGENTS.md"
else
    fail "CLAUDE.md does not import AGENTS.md"
fi

# 4. Generated docs are up to date.
if bash "$repo_root/scripts/docs-check.sh" >/dev/null 2>&1; then
    pass "generated docs are up to date"
else
    fail "generated docs are out of date (run 'make codemap state')"
fi

# 5. JSON Schema is valid and `ps --json` validates against it.
schema="$root/ps-schema.json"
"$bin" schema ps >"$schema"
ps_json=$("$bin" ps -a --json)
ps_file="$root/ps.json"
printf '%s\n' "$ps_json" >"$ps_file"
if python3 - "$schema" "$ps_file" <<'PY'
import json, sys
try:
    from jsonschema import Draft202012Validator as Validator
except ImportError:
    # Ubuntu ships jsonschema 3.2; the generated schemas only use draft-07
    # keywords, so draft-07 validation is sufficient.
    from jsonschema import Draft7Validator as Validator
schema = json.load(open(sys.argv[1]))
data = json.load(open(sys.argv[2]))
Validator.check_schema(schema)
Validator(schema).validate(data)
PY
then
    pass "ps --json validates against vessel schema ps"
else
    fail "ps --json does not validate against its schema"
fi

# 6. The overview and permission-aware policy answers have their required keys.
overview=$("$bin" overview --depth 0 --json 2>/dev/null || true)
if jq -e '.attention and .next_steps' >/dev/null 2>&1 <<<"$overview"; then
    pass "overview --depth 0 has attention and next_steps"
else
    fail "overview --depth 0 is missing attention/next_steps: $overview"
fi
tokens=$(printf '%s' "$overview" | bash "$repo_root/scripts/tokens.sh")
if [[ $tokens -lt 400 ]]; then
    pass "overview --depth 0 is under 400 tokens ($tokens)"
else
    fail "overview --depth 0 is $tokens tokens (budget 400)"
fi

policy=$("$bin" policy show --as me --json 2>/dev/null || true)
if jq -e '.inspected_user.profile and .you_may.bind_mounts_under' >/dev/null 2>&1 <<<"$policy"; then
    pass "policy show --as me reports capabilities and bind-mount roots"
else
    fail "policy show --as me is missing you_may/inspected_user"
fi

# 7. Feedback commands produce one JSON document.
if "$bin" --json agent report | jq -e '.total_denials and .by_rule' >/dev/null 2>&1; then
    pass "agent report --json is a single JSON document"
else
    fail "agent report --json is malformed"
fi
if "$bin" --json audit --denials --since 7d --profile agent | jq -e '.entries' >/dev/null 2>&1; then
    pass "audit --denials --since 7d --profile agent --json works"
else
    fail "top-level audit command is missing or malformed"
fi

# 8. Guide JSON includes topics and error codes; MCP config is valid JSON.
guide_json=$("$bin" guide --format json)
if jq -e '.topics | length > 0' >/dev/null 2>&1 <<<"$guide_json"; then
    pass "guide --format json has topics"
else
    fail "guide --format json is empty"
fi
if "$bin" mcp --print-config | jq -e '.mcpServers.vessel.command' >/dev/null 2>&1; then
    pass "mcp --print-config is valid JSON"
else
    fail "mcp --print-config is not valid JSON"
fi

# 9. Shell snippets: syntax-check all; execute the safe read-only ones.
snippet_dir="$root/snippets"
mkdir -p "$snippet_dir/agents" "$snippet_dir/guide"
extract_snippets() {
    local dir=$1
    awk -v dir="$dir" '
        /^```bash/ { inside = 1; block++; next }
        /^```/ { if (inside) { close(dir "/snippet-" block ".sh"); inside = 0 } next }
        inside { print > (dir "/snippet-" block ".sh") }
    '
}
extract_snippets "$snippet_dir/agents" <"$repo_root/AGENTS.md"
"$bin" guide | extract_snippets "$snippet_dir/guide"
syntax_failures=0
run_failures=0
ran=0
for snippet in "$snippet_dir"/*/*.sh; do
    [[ -e "$snippet" ]] || continue
    if ! bash -n "$snippet" 2>/dev/null; then
        echo "  invalid shell snippet: $snippet" >&2
        syntax_failures=$((syntax_failures + 1))
        continue
    fi
    # Only execute snippets made entirely of safe read-only vessel calls.
    if ! awk '
        /^[[:space:]]*$/ { next }
        /^[[:space:]]*#/ { next }
        /^vessel (--version|overview|commands|schema|explain|guide|mcp|policy show|agent report|ps|images|system df|doctor|context --help)/ { next }
        { exit 1 }
    ' "$snippet"; then
        continue
    fi
    if bash "$snippet" >/dev/null 2>&1; then
        ran=$((ran + 1))
    else
        echo "  snippet failed: $(head -n 1 "$snippet")" >&2
        run_failures=$((run_failures + 1))
    fi
done
if [[ $syntax_failures -eq 0 && $run_failures -eq 0 && $ran -gt 0 ]]; then
    pass "shell snippets are syntactically valid; $ran safe snippet(s) ran"
else
    fail "shell snippets: syntax=$syntax_failures run=$run_failures ran=$ran"
fi

if [[ $failures -ne 0 ]]; then
    echo "meta: $failures check(s) failed" >&2
    exit 1
fi
echo "meta: all checks passed"
