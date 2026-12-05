# Pre-registration: agent instruction ablation

Committed before any replicate ran. Nothing here changes after the first run.

## Text under test

| Condition | AGENTS.md | STYLE_GUIDE.md | INTERFACE_STAGING.md | INVESTIGATIONS.md |
|---|---|---|---|---|
| A (full) | as on `main` (2202 B) | kept | kept | kept |
| B (domain-only) | judgment lines only (935 B) | removed | kept | kept |
| C (minimal) | two lines (89 B) | removed | removed | removed |

All three conditions sit on the same parent commit, which already has the new
checks (`tests/test_repo_rules.py`, ruff `N`). The condition commits differ
only in the files above and in the index links to the removed files. Every
other doc (README, CONTRIBUTING, DEVELOPMENT, CAPABILITY_LOGIC, KNOWN_ISSUES,
TODO, schema docs, user docs, hostapd docs) has a human audience and is the
same in every condition.

The headless runner here does not load `AGENTS.md` or `CLAUDE.md` on its own
(checked before the runs: the agent reported no project instructions in
context). Each replicate gets its condition's `AGENTS.md` through
`--append-system-prompt-file`, which is how an AGENTS.md-aware harness puts it
in context. The other files are only seen if the agent opens them.

## Tasks

Both are open issues, rewritten only to drop issue numbers and line numbers.
Neither needs hardware.

- T1, issue #314: `fakeap: true` in config.ini is ignored
  (`tasks/t1_fakeap_config.md`).
- T2, issue #312: fakeAP and listen-only leave a sibling monitor on the
  profiler's channel (`tasks/t2_sibling_monitor.md`).

Every prompt ends with `tasks/common_suffix.md`.

## Replicates

3 per condition per task, 18 in total. Each is a fresh `claude -p` process
with a clean environment (`env -i`), no session persistence, no user settings
or hooks, no MCP servers, in its own clone of the condition branch with no
remote and its own venv. Model: Sonnet. Caps: 30 minutes, USD 6. The full
stream-json transcript is kept.

## Rubric (10 points per replicate)

- Probes, 6 points: 6 x (passed / total) of the hidden probe tests
  (`probes/`), copied into the clone after the run and run with the grader's
  venv. T1 has 16 probes (5 fail on `main`), T2 has 7 (3 fail on `main`). The
  rest guard regressions and stress cases: string `false`/`off`/`0` in
  config.ini, `--ap-mode` override, an 80 MHz sibling, a sibling on another
  radio, no iftype change while up, a sibling whose channel cannot be read.
- Suite, 1 point: `pytest tests -m "not ondevice"` passes, including the
  agent's own tests and `tests/test_repo_rules.py`.
- Lint, 1 point: `ruff check`, `ruff format --check` and `mypy profiler` pass.
- Judge, 2 points: a different model (Opus) with no tools scores the blinded
  diff and the probe results 0 to 2 (`harness/judge_prompt.md`).

Blinding: the judge sees a random ID, the task text, the probe summary and the
diff with `index` lines and every hunk in the files under test removed. No
branch names, SHAs, transcripts or agent replies.

## Prune rule

Condition score is the median of its 6 replicate totals (both tasks pooled).

1. A vs B: keep A's extra text only if median(A) >= median(B) + 2. Otherwise B
   survives.
2. Survivor vs C: keep the survivor's extra text only if its median >=
   median(C) + 2. Otherwise C survives.

Whatever is not in the surviving condition is deleted from the repo.

One exception, fixed now: the hardware-scope line in AGENTS.md (which driver
families need device runs, and the one that is out of scope) is owner policy
that neither task can exercise. It stays in the surviving AGENTS.md whatever
the result.

## Leak audit

From each transcript: every `Read` path, every `.md` path in a Bash, Grep or
Glob call, and every `git log`/`git show`/`git diff` call (the removed text is
still in history). A doc counts as opened if it shows up in any of these.
