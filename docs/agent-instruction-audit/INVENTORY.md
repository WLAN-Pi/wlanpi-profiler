# Inventory of agent-facing text

Sizes are bytes on `main` at `cf82dfd`. The repo has no skills, no cursor rules
(`.cursor/`, `.cursorrules`, `*.mdc`), no `CLAUDE.md` and no `.claude/` or
`.agents/` folder. `AGENTS.md` is the only file written for agents.

Classes used per claim:

- **R**: restates code, types, config or CI. Delete.
- **E**: mechanically enforceable. Convert to a test or lint, then delete.
- **J**: judgment a check cannot make. Keep only if short.
- **H**: reference for people (users, integrators, packagers). Not agent
  instructions; same in every eval condition, not pruned by this audit.
- **X**: wrong or stale against the code.

## Files written as instructions or design notes (the set under test)

### AGENTS.md (2202 B, now 469 B)

| Claim | Class | Where it lives now |
|---|---|---|
| Mark deliberate shortcuts with `ponytail:` naming ceiling and upgrade path | J | in condition B; deleted by the prune rule. The marker test's failure message carries it |
| Do not use `shortcut:`, `HACK:`, `XXX:` for this | E | `tests/test_repo_rules.py::test_shortcut_comments_use_the_ponytail_marker` |
| `TODO:` is for missing work, not a working simplification | J | in condition B; deleted by the prune rule |
| Find the ledger with `rg -n "ponytail:"` | R | deleted |
| Verify with `pytest -m "not ondevice"` and `ruff check/format` | R | `tox.ini`, CI workflows |
| Interface staging needs hardware runs on iwlwifi, ath12k, mt76/mt79xx; unit tests check order, not drivers | J | kept (pre-registered owner-policy exception) |
| Hardware check passes only when a client joins and a profile is written; `AP-ENABLED` proves nothing (ath12k history) | J | in condition B; deleted by the prune rule |
| Out-of-scope driver line (no device runs, never mentioned to the user) | J | kept (pre-registered owner-policy exception) |
| Never `iw dev X set type` while X is up | E | already enforced: `tests/test_interface.py::TestStagingNeverChangesIftypeWhileUp` |
| hostapd does the managed to AP switch; do not pre-empt it | E | already enforced: `test_hostapd` (`__ap` check) and `test_stage_hostapd_command_sequence` |
| Gate 11ax/11be on `HE/EHT Iftypes: AP` | E | already enforced: `manager.apply_ap_capability_gate` and its tests in `tests/test_cli.py`, `TestParseApCapabilities` |
| Read the reg domain with `parse_reg_domains`, do not grep `iw reg get` | E | `tests/test_repo_rules.py::test_iw_reg_get_output_goes_through_parse_reg_domains` |

### STYLE_GUIDE.md (1042 B, deleted)

| Claim | Class | Where it lives now |
|---|---|---|
| Update `CAPABILITY_LOGIC.md` when capabilities are added | J | deleted with the file by the prune rule |
| Class `UpperCamelCase`, constants `CAPS`, other names `lower_snake`, private `_x` | E | ruff `N` (pep8-naming) in `pyproject.toml` |
| Capitalize acronyms in CamelCase (`Dot11FT`) | J | dropped; follows scapy's names |
| Install and run tox, `tox -e lint`, `tox -e format` | R | `tox.ini`, CONTRIBUTING.md |

### INTERFACE_STAGING.md (1914 B, deleted)

| Claim | Class | Where it lives now |
|---|---|---|
| Scope: fakeAP only | R | |
| iwlwifi LAR: a scan clears `No IR`/`Disabled`; injection fails otherwise | R | code comments in `stage_interface_*` and `_radio_monitors_down` |
| iwlwifi six-step sequence with a monitor vif | X | code switches the primary itself to monitor for iwlwifi (`stage_interface_fakeap`) |
| USB driver section: no vif, host crash on vif delete, primary-as-monitor sequence | R | `stage_interface_fakeap` branch and its test |

### INVESTIGATIONS.md (13674 B, deleted)

| Section | Class | Note |
|---|---|---|
| Discovery performance, probe latency numbers | H | history; numbers are not checked anywhere |
| AP mode implementation, key files, staging order | R / X | staging order lists hostapd before the monitor vif; code creates the vif first |
| Wi-Fi 7 detection | R | `profiler/profiler.py` and `tests/test_wifi7_regression.py` |
| Driver investigations | R / H | duplicated in code comments and KNOWN_ISSUES.md |
| Lessons learned, future work | H | backlog belongs in issues |
| Header says "From branch: dev" | X | the repo has no `dev` branch (CONTRIBUTING.md) |

## Reference docs for people (not under test)

| File | Bytes | Class | Change in this PR |
|---|---|---|---|
| HOSTAPD_BUILD_AND_PATCHING_GUIDE.md | 38874 | H | none |
| RELEASE_NOTES.md | 16848 | H | fixed one broken link |
| CAPABILITY_LOGIC.md | 16141 | H, R | none; restates `profiler.py` parsing for readers of reports |
| INFO_FILE_SCHEMA.md | 13718 | H, E | key set now checked against `status.write_info` |
| LAST_SESSION_FILE_SCHEMA.md | 13077 | H, E, X | key set now checked against `status.write_last_session`; `configuration.interfaces` was missing; one dead link removed |
| docs/user/FAQ.md | 7842 | H | fixed four broken links |
| docs/user/CLI_USAGE.md | 7622 | H | none |
| docs/MONITORING.md | 6593 | H | fixed two broken links |
| hostapd/README.md | 6171 | H | none |
| README.md | 5952 | H | none |
| docs/user/CONFIGURATION.md | 5497 | H | none |
| DEPLOYMENT.md | 5306 | H | none |
| debian/wlanpi-profiler.1.md | 5019 | H | none |
| DEVELOPMENT.md | 4802 | H, R | none |
| UPGRADING_WITH_PIPX.md | 4368 | H | none |
| docs/developer/TESTING.md | 3988 | H, X | fixed three broken links; its test tree and `tests/fixtures/` paths do not exist |
| INSTALLING_WITH_PIPX.md | 3651 | H | none |
| docs/README.md | 3519 | H | fixed two broken links, removed one to a file that does not exist |
| docs/scapy_examples.md | 3418 | H | none |
| profiler/templates/README.md | 3181 | H, R | none |
| KNOWN_ISSUES.md | 2623 | H | none; linked from user docs |
| docs/scapy_beacon_tx_example.md | 2486 | H | none |
| docs/user/QUICKSTART.md | 2423 | H | fixed three broken links |
| CONTRIBUTING.md | 1944 | H, J | none |
| TODO.md | 1912 | H | none; four backlog items that fit issues better |
| docs/howto_setup_nic_for_Tx.md | 1241 | H | none |
| docs/notes.md | 941 | H | none |
| docs/aruba_ap_ota_capture_notes.md | 589 | H | none |
| debian/MANPAGE.md | 488 | H | none |

## New checks

| Check | Replaces |
|---|---|
| `tests/test_repo_rules.py::test_shortcut_comments_use_the_ponytail_marker` | AGENTS.md marker rule |
| `tests/test_repo_rules.py::test_iw_reg_get_output_goes_through_parse_reg_domains` | AGENTS.md reg domain rule |
| `tests/test_repo_rules.py::test_relative_markdown_links_resolve` | none; found 15 broken links |
| `tests/test_repo_rules.py::test_info_file_schema_doc_matches_write_info` | drift between INFO_FILE_SCHEMA.md and code |
| `tests/test_repo_rules.py::test_last_session_schema_doc_matches_write_last_session` | drift between LAST_SESSION_FILE_SCHEMA.md and code; found one |
| ruff `N` in `pyproject.toml` | STYLE_GUIDE.md naming rules |
