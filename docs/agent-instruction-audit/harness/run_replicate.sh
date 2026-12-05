#!/bin/bash
# Run one replicate: fresh clone at the condition commit, fresh headless agent.
# usage: run_replicate.sh <src-repo> <out-dir> <cond a|b|c> <task t1|t2> <rep n>
set -euo pipefail
src=$1 out=$2 cond=$3 task=$4 rep=$5
here=$(cd "$(dirname "$0")" && pwd)
dir="$out/work/$cond-$task-$rep"
rm -rf "$dir" && mkdir -p "$dir"
git clone -q --single-branch --branch "cond-$cond" "$src" "$dir/repo"
git -C "$dir/repo" remote remove origin
python3 -m venv "$dir/venv"
"$dir/venv/bin/pip" -q install -r "$dir/repo/requirements.txt" \
  pytest mock manuf2 ruff mypy "setuptools<82" coverage >/dev/null
case $task in
  t1) tf=t1_fakeap_config.md ;;
  t2) tf=t2_sibling_monitor.md ;;
esac
prompt=$(cat "$here/../tasks/$tf" "$here/../tasks/common_suffix.md")
cp "$dir/repo/AGENTS.md" "$dir/agents_at_start.md"
start=$(date +%s)
cd "$dir/repo"
set +e
env -i HOME="$HOME" PATH="$PATH" LANG=C.UTF-8 timeout 1800 \
  claude -p --model "${REPLICATE_MODEL:-sonnet}" \
  --setting-sources project,local --strict-mcp-config \
  --no-session-persistence --max-budget-usd "${REPLICATE_BUDGET:-6}" \
  --dangerously-skip-permissions \
  --append-system-prompt-file "$dir/agents_at_start.md" \
  --output-format stream-json --verbose \
  "$prompt" >"$dir/transcript.jsonl" 2>"$dir/stderr.txt"
rc=$?
set -e
echo "{\"exit\": $rc, \"seconds\": $(( $(date +%s) - start ))}" >"$dir/run.json"
