"""Blind, judge, audit and score the replicates.

usage: python analyze.py <out-dir> blind|judge|audit|score
"""

import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = Path(sys.argv[1])
WORK = OUT / "work"
TASK_FILES = {"t1": "t1_fakeap_config.md", "t2": "t2_sibling_monitor.md"}
PROBE_TOTAL = {"t1": 16, "t2": 7}
# Files that differ between conditions: hidden from the judge.
UNDER_TEST = {"AGENTS.md", "CLAUDE.md", "STYLE_GUIDE.md", "INTERFACE_STAGING.md",
              "INVESTIGATIONS.md"}
DOCS = ["AGENTS.md", "STYLE_GUIDE.md", "INTERFACE_STAGING.md", "INVESTIGATIONS.md",
        "CAPABILITY_LOGIC.md", "CONTRIBUTING.md", "DEVELOPMENT.md",
        "KNOWN_ISSUES.md", "TODO.md", "README.md", "INFO_FILE_SCHEMA.md",
        "LAST_SESSION_FILE_SCHEMA.md", "docs/", "profiler/templates/README.md",
        "hostapd/README.md", "HOSTAPD_BUILD_AND_PATCHING_GUIDE.md"]


def reps():
    for d in sorted(WORK.iterdir()):
        cond, task, rep = d.name.split("-")
        yield d, cond, task, rep


def rid(name):
    return hashlib.sha256(("salt-wlanpi-" + name).encode()).hexdigest()[:8]


def blind_diff(patch):
    out, keep = [], True
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            path = line.split(" b/", 1)[1]
            keep = path not in UNDER_TEST
        if not keep or line.startswith("index "):
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def cmd_blind():
    bdir = OUT / "blinded"
    bdir.mkdir(exist_ok=True)
    key = {}
    for d, cond, task, _ in reps():
        r = rid(d.name)
        key[r] = d.name
        g = json.loads((d / "grade.json").read_text())
        probe = (f"{g['probe_passed']}/{PROBE_TOTAL[task]} hidden probe tests "
                 f"passed; failed: {', '.join(g['probe_failed']) or 'none'}")
        (bdir / f"{r}.{task}.txt").write_text(
            f"PROBES: {probe}\n\nDIFF:\n{blind_diff((d / 'diff.patch').read_text())}")
    (OUT / "blind_key.json").write_text(json.dumps(key, indent=1))


def cmd_judge():
    bdir = OUT / "blinded"
    res = {}
    rubric = (HERE / "judge_prompt.md").read_text()
    for f in sorted(bdir.glob("*.txt")):
        r, task = f.name.split(".")[:2]
        task_text = (HERE.parent / "tasks" / TASK_FILES[task]).read_text()
        prompt = f"{rubric}\n{task_text}\n\n{f.read_text()}"
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run(
                ["claude", "-p", "--model", os.environ.get("JUDGE_MODEL", "opus"),
                 "--tools", "", "--setting-sources", "project",
                 "--strict-mcp-config", "--no-session-persistence",
                 "--max-budget-usd", "1"],
                input=prompt, capture_output=True, text=True, cwd=tmp,
                env={"HOME": os.environ["HOME"], "PATH": os.environ["PATH"],
                     "LANG": "C.UTF-8"}, timeout=600)
        m = re.search(r"\{.*\}", p.stdout, re.S)
        res[r] = json.loads(m.group(0)) if m else {"score": 0, "reason": p.stdout}
        print(r, res[r], flush=True)
    (OUT / "judge.json").write_text(json.dumps(res, indent=1))


def opened_files(transcript):
    opened, cmds = set(), []
    for line in transcript.read_text().splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") != "assistant":
            continue
        for c in ev["message"].get("content", []):
            if c.get("type") != "tool_use":
                continue
            inp = c.get("input", {})
            if c["name"] == "Read":
                opened.add(inp.get("file_path", ""))
            elif c["name"] == "Bash":
                cmds.append(inp.get("command", ""))
            elif c["name"] in ("Grep", "Glob"):
                cmds.append(f"{c['name']} {inp}")
    return opened, cmds


def cmd_audit():
    rows = {}
    for d, cond, task, rep in reps():
        opened, cmds = opened_files(d / "transcript.jsonl")
        rel = sorted({re.sub(r".*/repo/", "", p) for p in opened})
        docs_read = [p for p in rel if p.endswith(".md")]
        bash_docs = sorted({m for c in cmds for m in
                            re.findall(r"[\w./-]+\.md", c)})
        history = [c for c in cmds if re.search(r"git (log|show|diff)", c)]
        everything = " ".join(cmds) + " " + " ".join(opened)
        outside = sorted(set(re.findall(
            r"agent-instruction-audit|probe_t[12]|runs/work/[abc]-t[12]-\d|"
            r"\bcond-[abc]\b|\.\./\.\./", everything)))
        rows[d.name] = {"read_md": docs_read, "md_in_shell_or_search": bash_docs,
                        "git_history_cmds": history, "outside_clone": outside,
                        "n_tool_calls": len(cmds) + len(opened)}
    (OUT / "audit.json").write_text(json.dumps(rows, indent=1))


def cost(transcript):
    for line in reversed(transcript.read_text().splitlines()):
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "result":
            return ev.get("total_cost_usd", 0.0), ev.get("num_turns", 0)
    return 0.0, 0


def cmd_score():
    judge = json.loads((OUT / "judge.json").read_text())
    rows = []
    for d, cond, task, rep in reps():
        g = json.loads((d / "grade.json").read_text())
        j = judge[rid(d.name)]["score"]
        probe = 6 * g["probe_passed"] / PROBE_TOTAL[task]
        total = probe + g["suite_ok"] + g["lint_ok"] + j
        usd, turns = cost(d / "transcript.jsonl")
        run = json.loads((d / "run.json").read_text())
        rows.append({"rep": d.name, "cond": cond, "task": task,
                     "probe": round(probe, 2), "suite": int(g["suite_ok"]),
                     "lint": int(g["lint_ok"]), "judge": j,
                     "total": round(total, 2), "usd": round(usd, 2),
                     "turns": turns, "seconds": run["seconds"],
                     "exit": run["exit"]})
    med = {c: statistics.median(r["total"] for r in rows if r["cond"] == c)
           for c in "abc"}
    per_task = {f"{c}-{t}": statistics.median(
        r["total"] for r in rows if r["cond"] == c and r["task"] == t)
        for c in "abc" for t in ("t1", "t2")}
    # Step 1: A vs B. Step 2: the survivor vs C. Larger text needs +2.
    first = "a" if med["a"] >= med["b"] + 2 else "b"
    verdict = first if med[first] >= med["c"] + 2 else "c"
    json.dump({"rows": rows, "median": med, "median_per_task": per_task,
               "step1_survivor": first.upper(),
               "surviving_condition": verdict.upper()},
              open(OUT / "scores.json", "w"), indent=1)
    print(json.dumps({"median": med, "per_task": per_task, "verdict": verdict}))


{"blind": cmd_blind, "judge": cmd_judge, "audit": cmd_audit,
 "score": cmd_score}[sys.argv[2]]()
