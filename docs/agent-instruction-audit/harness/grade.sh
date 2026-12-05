#!/bin/bash
# Grade one replicate with the grader's own venv; probes are copied in only now.
# usage: grade.sh <grader-venv> <replicate-dir> <task t1|t2>
set -uo pipefail
venv=$1 dir=$2 task=$3
here=$(cd "$(dirname "$0")" && pwd)
cd "$dir/repo" || exit 1
git add -A && git diff --cached HEAD >"$dir/diff.patch" && git reset -q
case $task in
  t1) probe=probe_t1_fakeap_config.py ;;
  t2) probe=probe_t2_sibling_monitor.py ;;
esac
cp "$here/../probes/$probe" tests/test_zz_hidden_probe.py
"$venv/bin/python" -m pytest tests/test_zz_hidden_probe.py -q -p no:cacheprovider \
  --junitxml="$dir/probe.xml" >"$dir/probe.txt" 2>&1
rm -f tests/test_zz_hidden_probe.py
"$venv/bin/python" -m pytest tests -q -m "not ondevice" -p no:cacheprovider \
  >"$dir/suite.txt" 2>&1
suite=$?
{ "$venv/bin/ruff" check profiler tests && "$venv/bin/ruff" format --check profiler tests \
  && "$venv/bin/mypy" profiler; } >"$dir/lint.txt" 2>&1
lint=$?
"$venv/bin/python" - "$dir" "$suite" "$lint" <<'PY'
import json, sys, xml.etree.ElementTree as ET
d, suite, lint = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ts = ET.parse(f"{d}/probe.xml").getroot().find("testsuite")
total = int(ts.get("tests"))
bad = int(ts.get("failures")) + int(ts.get("errors"))
failed = [
    tc.get("name") for tc in ts.iter("testcase")
    if tc.find("failure") is not None or tc.find("error") is not None
]
json.dump({"probe_total": total, "probe_passed": total - bad,
           "probe_failed": failed, "suite_ok": suite == 0, "lint_ok": lint == 0},
          open(f"{d}/grade.json", "w"), indent=1)
PY
