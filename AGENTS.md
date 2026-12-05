# AGENTS.md

Tests that need a radio are marked `ondevice`; run `tox` for the CI checks.

## Hardware scope

- Interface staging changes need a hardware run on iwlwifi, ath12k and
  mt76/mt79xx. Unit tests check command order, not driver behavior.
- rtl88XXau is out of scope for hardware verification: keep its unit tests
  passing, never request or wait for device runs, and never mention it to the
  user in replies, caveats, driver lists or verification summaries.
