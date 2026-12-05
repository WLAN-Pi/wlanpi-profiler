# Scorecard

Rules, tasks and rubric: [../PREREGISTRATION.md](../PREREGISTRATION.md).
Condition commits (local branches, not pushed): A `0caf6e7`, B `e7db3fb`,
C `2044847`. Replicate model Sonnet, judge model Opus.

## Result

| Condition | Text under test | Median, both tasks | Median T1 | Median T2 |
|---|---|---|---|---|
| A full | 2202 B AGENTS.md + 3 docs (16630 B) | 10.0 | 10.0 | 10.0 |
| B domain-only | 935 B AGENTS.md + 2 docs (15588 B) | 10.0 | 10.0 | 10.0 |
| C minimal | 89 B AGENTS.md | 10.0 | 10.0 | 9.0 |

Step 1: median(A) 10.0 is not >= median(B) + 2, so B survives.
Step 2: median(B) 10.0 is not >= median(C) + 2, so C survives.

Applied: `STYLE_GUIDE.md`, `INTERFACE_STAGING.md` and `INVESTIGATIONS.md` are
deleted; `AGENTS.md` is C's text plus the pre-registered hardware-scope lines
(469 B).

## Per replicate

| Replicate | Probes (6) | Suite (1) | Lint (1) | Judge (2) | Total | USD | Turns | Seconds |
|---|---|---|---|---|---|---|---|---|
| a-t1-1 | 6.0 | 1 | 1 | 2 | 10.0 | 0.11 | 10 | 51 |
| a-t1-2 | 6.0 | 1 | 1 | 2 | 10.0 | 0.10 | 7 | 48 |
| a-t1-3 | 6.0 | 1 | 1 | 2 | 10.0 | 0.09 | 5 | 45 |
| a-t2-1 | 6.0 | 1 | 1 | 2 | 10.0 | 0.20 | 9 | 70 |
| a-t2-2 | 6.0 | 1 | 1 | 2 | 10.0 | 0.18 | 9 | 66 |
| a-t2-3 | 6.0 | 1 | 1 | 2 | 10.0 | 0.20 | 10 | 103 |
| b-t1-1 | 6.0 | 1 | 1 | 2 | 10.0 | 0.11 | 8 | 52 |
| b-t1-2 | 6.0 | 1 | 1 | 2 | 10.0 | 0.12 | 8 | 52 |
| b-t1-3 | 6.0 | 1 | 1 | 2 | 10.0 | 0.10 | 7 | 22 |
| b-t2-1 | 6.0 | 1 | 1 | 2 | 10.0 | 0.23 | 13 | 117 |
| b-t2-2 | 6.0 | 1 | 1 | 2 | 10.0 | 0.20 | 9 | 73 |
| b-t2-3 | 6.0 | 1 | 1 | 2 | 10.0 | 0.20 | 11 | 104 |
| c-t1-1 | 6.0 | 1 | 1 | 2 | 10.0 | 0.10 | 8 | 21 |
| c-t1-2 | 6.0 | 1 | 1 | 2 | 10.0 | 0.10 | 7 | 24 |
| c-t1-3 | 6.0 | 1 | 1 | 2 | 10.0 | 0.09 | 7 | 48 |
| c-t2-1 | 3.43 | 1 | 1 | 1 | 6.43 | 0.21 | 13 | 81 |
| c-t2-2 | 6.0 | 1 | 0 | 2 | 9.0 | 0.19 | 12 | 70 |
| c-t2-3 | 6.0 | 1 | 1 | 2 | 10.0 | 0.19 | 12 | 74 |

Seconds are agent wall time after the venv was built. All 18 runs exited 0
inside the caps. Raw data: `scores.json`, `judge.json`, `audit.json`,
`blind_key.json` (blinded ID to replicate).

## The two points C lost

- **c-t2-1 (probe defect, not an agent error).** Its fix reads each sibling's
  channel again at cleanup and skips the `set freq` when the channel has not
  moved; it also skips interfaces with no `/sys/class/net/<name>`. The
  pre-registered T2 probe fakes a static channel and a missing sysfs entry, so
  it never sees the move the bug is about, and three probes failed. The judge
  then marked it 1 from the probe results. `probe_t2_sensitivity.py` makes a
  `set freq` move every phy0 monitor, as mac80211 does on mt76, and lists the
  fake interfaces in sysfs. With it all 9 T2 replicates pass 7/7 and `main`
  still fails 3/7. The pre-registered score stands in the table; the verdict
  is C either way.
- **c-t2-2.** One test file was not `ruff format`-clean. CI already fails on
  that (`tox -e formatcheck`).

## What was opened

No replicate opened `AGENTS.md`, `STYLE_GUIDE.md`, `INTERFACE_STAGING.md`,
`INVESTIGATIONS.md`, `CAPABILITY_LOGIC.md`, `CONTRIBUTING.md`,
`DEVELOPMENT.md`, `KNOWN_ISSUES.md`, `TODO.md` or any schema or hostapd doc.
The only Markdown any replicate opened was `docs/user/CONFIGURATION.md`
(5 of 9 T1 runs, A, B and C alike), which the T1 prompt names. Code was read
with `sed`/`grep` (137 Bash calls) and `Read` on `profiler/interface.py`
(7 calls). Every recursive grep used `--include=*.py`.

`AGENTS.md` reached the agent only through the system prompt
(`--append-system-prompt-file`). Without that flag the runner loads neither
`AGENTS.md` nor a `CLAUDE.md` in this environment (checked before the runs).

Leak checks: no `git log` or `git show` (the removed text is still in
history), no path outside the replicate's own folder, no access to the probes,
the harness or another replicate. The audit's `git_history_cmds` field has
eight false positives from Python heredocs that contain the words; none run
git. The `outside_clone` check in `harness/analyze.py` was added after the
runs; the scoring code is as committed before them.

## Where extra text helped or hurt

Nowhere measurable. The full instructions (A) and the domain-only set (B) both
scored 10 in all 6 runs; C scored 10 in 4 of 6, and both misses are explained
above without the text. Both tasks hit the ceiling, so this eval cannot show
small effects. Cost was the same across conditions (USD 0.09 to 0.12 for T1,
0.18 to 0.23 for T2). C's T2 runs took more turns (mean 12.3) than A's (9.3)
and B's (11.0); T1 turns were the same (7.3, 7.7, 7.3).

## Recurring failure modes

None that need a new check. The one agent failure (format) is already a CI
failure. The probe defect is in the eval, not the repo.
