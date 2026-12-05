Release 2.1.7

**Corrupt frames are no longer profiled as clients**

- Captured frames whose 802.11 protocol version is not 0 are dropped and
  counted in `invalid_frame_count`, in live capture and in `--pcap`
  analysis. Corrupt frames that kept the association request type were
  profiled as clients, writing junk profiles with random MACs, adding them
  to the day's CSV and inflating `total_clients_seen` (#316). Profiles
  already written this way are not removed.

Release 2.1.6

**fakeAP is refused on Qualcomm ath12k radios**

- On a Qualcomm WCN785x (`ath12k`, the WLAN Pi M4 radio), `--fakeap` now
  exits before touching the radio with `fakeAP mode is not supported on
  wlan0 (ath12k_wifi7_pci): the driver cannot inject frames. Use hostapd mode
  (the default).` The reason is written to the status file, so Core and the
  WebUI show it. ath12k drops every frame sent on a monitor interface, so
  fakeAP used to run without an error while nothing reached the air (#311).
  Other drivers are unchanged.
- `--fakeap --noprep` no longer crashes with `UnboundLocalError` on every
  driver.
- Hostapd mode (the default) on ath12k needs a WLAN Pi kernel with
  `ath12k-wlanpi-mgmt-rx-to-monitor-without-vdev.patch`
  (WLAN-Pi/wlanpi-kernel#61, WLAN-Pi/wlanpi-kernel#62). Without it, clients join but are never
  profiled (#298).

Release 2.1.5

**The profiler leaves the radio as it found it**

- On Intel BE200 (iwlwifi), the hostapd AP no longer fails to start while
  Core's monitor on the same radio (`wlanpiN`) is up. The LAR scan that
  clears No-IR crashed the firmware in that state, so the channel stayed
  No-IR and the profiler exited. Staging now takes the radio's other up
  monitors down before the scan and brings them back up afterwards, on their
  channel. Other drivers are unchanged.
- After the profiler stops, the primary interface is left down if it was
  down before (the usual state on a WLAN Pi), instead of always up. An up,
  idle managed interface made channel changes on the radio's monitors fail
  with `EBUSY`, so a capture on that radio after the profiler got few or no
  frames.

Release 2.1.4-3

**The profiler never starts at boot**

- `wlanpi-profiler.service` no longer has an `[Install]` section, so it can't
  be enabled. Upgrading also removes the boot-time enable symlink that
  releases before 2.1.2 created by default: on devices first installed with
  one of those, the 2.1.2 fix never applied and the profiler kept starting an
  AP at boot after every upgrade. Start it on demand with
  `systemctl start wlanpi-profiler`, or from Core, the WebUI or the front
  panel.
- The front panel profiler menu works again on devices where the service was
  disabled; it treated `disabled` as "not available".

Release 2.1.4

**hostapd mode fixes (#283)**

- Fix hostapd AP mode failing to start on every non-Intel adapter since 2.1.1
  with `staging command failed: iw dev wlanX set type __ap` (rc 240, `-EBUSY`).
  Staging ran `set type __ap` while the interface was still up from the LAR
  scan; mac80211 rejects an iftype change on a running interface unless the
  driver implements `change_interface`, which only iwlwifi does. The command
  was redundant (hostapd's nl80211 driver performs the managed->AP switch
  itself, including the down/retry) and is removed. Verified on ath12k
  (WCN785x), mt7925u, mt7921e, mt7921u, mt76x2u and iwlwifi (BE200)
- Auto-disable 802.11ax/802.11be for AP mode when the phy does not advertise
  HE/EHT AP support (`iw phy info` `HE Iftypes`/`EHT Iftypes`). hostapd 2.12
  exits with `MLD: Not supported by the driver` when asked for `ieee80211be`
  on a Wi-Fi 6E (MT7921) or Wi-Fi 5 (MT7612U) phy (#243)
- Country-code detection now reads the regulatory domain that applies to the
  selected phy: a self-managed phy (iwlwifi, ath12k) that has resolved a
  country uses it, otherwise the global domain applies. It no longer borrows
  the country from a different phy (an unset global domain with a
  self-managed ath12k on another phy previously started, or failed, at
  random), and the "unset" error names the fix
  (`sudo wlanpi-reg-domain set XX`). The "reg domain appears unset" startup
  warning uses the same logic instead of a driver-name special case
- Stale `wlanXprofiler` vifs left by an earlier hostapd or listen-only run are
  now removed by name in every staging mode, including iwlwifi/rtl88XXau
  fakeAP where no vif is used (the old check depended on `requires_vif`,
  which those paths clear)
- Stale-vif removal only runs when the vif exists and is logged, removing the
  spurious `command failed rc=237: iw dev wlanXprofiler del` warnings

**CLI**

- `profiler --list-interfaces` (and the old `--list_interfaces`) no longer
  requires root, runs before any config loading or other utility mode, and
  never writes `/run` status or `last-session.json` (including on Ctrl-C /
  SIGTERM, which previously ran the full session teardown and could clobber a
  running service's state; `--pcap` gets the same protection). `/usr/sbin` is
  added to `PATH` so `iw`/`ethtool` resolve from non-login shells

Release 2.1.3

**CLI**

- Add shell tab-completion for `profiler` (via `argcomplete`). Installed to
  `/usr/share/bash-completion/completions/profiler` on the Debian package
  (`Recommends: bash-completion`). `-i <TAB>` completes local interface
  names; `--config`, `--pcap`, `--files_path`, `--hostapd-config` complete
  paths. Other install methods can run
  `eval "$(register-python-argcomplete profiler)"`.

Release 2.1.2

**Packaging fix**

- `wlanpi-profiler.service` is no longer enabled or started automatically on
  package install/upgrade. debhelper defaults previously enabled and started
  the unit as soon as the package was installed, which unconditionally
  started an AP on a guessed wireless interface with no user interaction.
  Run `systemctl enable --now wlanpi-profiler` to run it as a service.

Release 2.1.1

**Capability advertising fixes**

- Advertise 4 spatial streams in the HE-MCS maps (was driver NSS only)
- Fix the EHT Operation Basic MCS/NSS Set encoding (`0xff` -> `0x44`)
- Re-enable advanced EHT PHY capabilities (MCS 15, MU beamformer, partial-BW
  MU-MIMO); `PPE_THRESHOLD_PRESENT` is deliberately left unset so the EHT
  Capabilities IE stays well-formed

**fakeAP fixes**

- Fix fakeAP crashing the iwlwifi firmware: injecting beacons from a monitor
  vif while the primary interface was down tripped a firmware assert
  (`IML/ROM error/state 0x00000B03` -> `Device error - reprobe!`), which removed
  the interfaces. fakeAP now stages the primary interface itself as the monitor,
  keeps it up, and runs the LAR scan so the operating channel is unlocked before
  injecting
- Allow fakeAP to run on a different interface than AP mode

**OTA test fixes**

- EHT-MCS nibbles are the max NSS directly (removed an off-by-one in the
  test decoders)
- MLD max-simultaneous-links test read the wrong MLE common-info offset
- EHT MAC expectation updated to `0xb7` (Triggered TXOP Sharing Mode 1)
- Patch log-message expectations aligned with the current patch set

Release 2.1.0

**hostapd 2.12**

- Bundled hostapd updated from 2.11 to 2.12
- Fixes CVE-2026-58374 (Wi-Fi 7 MLO/EHT out-of-bounds write during
  association) and the upstream 2026-1 multi-link parsing vulnerabilities
- Profiler hostapd patch set rebased onto 2.12
- hostapd version is now parameterized via `hostapd/VERSION`; the build
  emits binaries to `hostapd/build/`

Release 2.0.0

**Breaking changes**

**Runtime file path migration:**

- Runtime files moved from `/var/run/` to `/run/` (modern canonical path)
- Both paths work identically due to symlink (`/var/run/` -> `/run/`)
- No action required for existing integrations

**JSON file naming:**

- Monitoring files now include explicit `.json` extension:
  - `/run/wlanpi-profiler.status.json` - Lifecycle state
  - `/run/wlanpi-profiler.info.json` - Operational metrics

- Legacy files unchanged:
  - `/run/wlanpi-profiler.ssid` - Current SSID (plain text)
  - `/run/wlanpi-profiler.last_profile` - Last MAC (plain text)

**New features**

**Persistent state file:**

- New file: `/var/lib/wlanpi-profiler/state.json`
- Contains last-run session information (survives reboot)
- Useful for post-mortem analysis and monitoring
- World-readable for Web UI integration (runs as `wlanpi` user)
- See [LAST_SESSION_FILE_SCHEMA.md](LAST_SESSION_FILE_SCHEMA.md) for details

**AP mode default:**

- AP mode with hostapd is now the default (was FakeAP/monitor-only mode)
- Use `--fakeap` flag for legacy behavior
- Much improved client discovery: 1-2 seconds (5-10x improvement)

**Status & info files:**

- Real-time monitoring via JSON files in `/run/`
- Schema-versioned with comprehensive field documentation
- See [INFO_FILE_SCHEMA.md](INFO_FILE_SCHEMA.md) for details

**Schema versioning:**

- All JSON files include `schema_version` and `profiler_version` fields
- Enables graceful handling of format changes
- Breaking changes increment major version (1.0 -> 2.0)
- Backward-compatible additions increment minor version (1.0 -> 1.1)

**Other changes**

- GCMP-256 cipher detection refactored: replaced single `gcmp256` boolean with separate `group_cipher` and `pairwise_cipher` capabilities (database schema change)
- Dynamic country code detection from `iw reg get` 
- Improved Wi-Fi 6E/7 capability detection (Dozen+ new capabilities: SCS, MSCS, EHT MAC/PHY, MLE with 9 sub-capabilities, SAE H2E)
- Probe response optimization 
- Consolidate performance investigations into INVESTIGATIONS.md
- Update CAPABILITY_LOGIC.md 
- Fix DTIM count in fakeAP beacon frames (5 -> 0)
- Fix config structure tests to include ap_mode/fakeap fields

Release 1.0.17

- Allow user to disable addition of Profiler vendor information elements
- Re-order IEs in frame generation by numerical order

Release 1.0.16

- Chipset lookup via heuristics
- Profile VHT Beamformee STS Capability
- Profile HE Beamformee STS Capability
- Fix crash in OUI profiling (caused by certain Wi-Fi 7 clients)
- Add basic Wi-Fi 7 profiling (presence of EHT IEs)
- Add Profiler Vendor IE with TLVs for profiler version and system version
- Switch dependency on manuf to manuf2 fork

Release 1.0.15

- Handle traceback when config.ini is corrupt

Release 1.0.14

- Trim package size. Moves testing toolchain (e.g. tox and coveragebadge) into extras so they are not installed inside the distributed Debian package.

Release 1.0.13

- Save last profiled MAC address with no delimiters to /var/run/wlanpi-profiler.last_profile.

Release 1.0.12

- When profiler beacons, /var/run/wlanpi-profiler.ssid is created with the contents of the SSID for the fake soft AP.
- When profiler stops, /var/run/wlanpi-profiler.ssid is deleted.
- Default SSID is Profiler xxx where xxx is the last 3 of the eth0 MAC.

Release 1.0.11

- Write SSID to a record file when beaconing (for QR code generation on FPMS)
- Fix bug which caused CPU pinning to 100% on one of the cores
- Fix issue handling case sensitive sanitizing of vendor OUIs

Release 1.0.10

- bump manuf from 1.1.3 to 1.1.5 to fix linkrot for well known address (wka) URL 

Release 1.0.9

- Add detection for 6 GHz out-of-band as a supported alternative operating class
- Add detection for 6 GHz in-band for band capabilities found when the client associations in 6 GHz
- Improve `--list_interface` output
- Add `--debug` option as shorthand for `--logging debug`
- Improvements to interface staging and diagnostics

Release 1.0.8

- Add `-f` option to specify frequency rather than `-c`, only one or the other is allowed
- Improvements to interface staging and diagnostics
- Add `--list_interfaces` option to print out interfaces with their respective information
- For monitor mode, default behavior is to create a vif, except for rtl88XXau cards
- Interface staging changes (management of a monitor interface) for Intel AX2XX
- Bump manuf from 1.1.1 to 1.1.3 to resolve URL changes and prevent URL redirection problems
- Print more helpful information to the screen when updating manuf (--oui_update) from profiler

Release 1.0.7

- Allow read of pcap file when no WLAN NICs are present
- Allow reading and analysis of multiple association requests in a single pcap
- Make output to screen less noisy by default
- Add output to JSON flat file to support backend
- Fix listen only/passive mode (--noAP) which listens for any association request on a set channel
- Remove draft label from 802.11ax detection
- Add MCS detection for 802.11ac and 802.11ax
- Add 160 MHz support for 802.11ac and 802.11ax
- Add feature detection for 802.11ax TWT, Punctured Preamble, HE SU Beamformer, HE SU Beamformee, HE (ER) Extended Range, UORA (Uplink OFDMA Random Access), and BSR Control (Buffer Status Report)
- Basic Wi-Fi 6E client association pcap profiling
- Add Intel to client manufacturer detection heuristic
- Interface staging improvements
- Fix crash that happens when utf-8 decoding fails

Release 1.0.6

- Replace pipx packaging with debian packaging

Release 1.0.5

- Add support for deleting profiled files (.txt and .pcap) in addition to reports
- Improve test coverage

Release 1.0.4 

- Fix issue preventing a client from being profiled again in the same session when switching between Private MAC and Device MAC
- Fix problem with oui lookups sometimes failing
- Add Samsung to the client heuristics detection
- Add unit tests for client heuristics detection

Release 1.0.3

- Add heuristics to resolve the manufacturer when a client is using a randomized mac address
- Fix forged beacon interval

Release 1.0.2

- Add basic detection for randomized mac addresses

Release 1.0.1

- Bump scapy version from 2.4.3 to 2.4.4

Release 1.0.0-alpha3

- Improve test coverage
- Begin detecting and reporting on changed client capabilities
- App now looks for config.ini in /etc/profiler2/

Release 1.0.0-alpha2

- Add --yes arg to support automatic yes to --clean y/n prompt
- Refactors; bump tox version in requirements
- Remove menu mode code that is no longer used in WLAN Pi v2 builds
- Allow user to check help usage and version without root permissions
- Remove airmon-ng check kill from interface preparation when profiler is run
- Refactor and improve test coverage
- Fix error where argparse fails to allow profiler to run on channel 2
- Rename GH workflow

Release 1.0.0-alpha1

- Bump major to 1 because package is in production WLAN Pi image.
- Create and change default branch from master to main
- Fix handling of `--no11r` and `--no11ax` modes from either CLI args or config file
- Menu mode tweaks and is now enabled by default
- Minor changes to flat file output such as including the capture channel
- `manuf` is no longer abandoned: replaced it's fork `manuf-ng` and updated `manuf` to working version

Release 0.1.dev6:

- Fix a helper function returning wrong IP of SSH session
- Place all flat files for a particular client in its subfolder
- Lock down scapy to version 2.4.3
- Change 5.0 GHz band marking to 5.8GHz

Release 0.1.dev5:

- Fix bug that prevents profiler.service starting from cockpit
- Only run on Python>=3.7 

Release 0.1.dev4:

- Specify required scapy version in install_requires and requirements

Release 0.1.dev3:

- Console_scripts entry point changed from profiler2 to profiler
- Minor bug fixes
- Fix permissions check

Release 0.1.dev2:

- 2.4 or 5 GHz markings are now appended to filenames for flat files
- Minor refactors and bug fixes
- Allow user to run w/o valid WLAN interface for pcap analysis mode (say running from WSL)
- Remove pymongo dependency and related code

Release 0.1.dev1:

- Port of original [profiler](https://github.com/WLAN-Pi/profiler) to Python 3.7 (:snake:)
- Dependency on `sheriffsparks/scapy-fakeap` removed
- Project is now packaged instead of a single script file (e.g. `python3 -m pip install .` from repo root dir works)
- Enable UTF-8 support for SSID broadcasting (because emoji :grinning:)
- BPF filters applied to scapy's `sniff()` function in attempt to address perf issues with processing beacon overhead
- Leverage multiprocessing stdlib package to separate beacon, sniffing, and profiler code onto different processes
- Interface prepartion commands `iwconfig` and `ipconfig` replaced with `iw` and `ip` equivalents
- `manuf` package appears to be abandoned in Py3. replaced with [manuf-ng](https://github.com/daniel-leicht/manuf-ng)
- Add `--oui_update` switch to trigger manuf.py to update the local OUI flat file from Internet
- Add `--no11ax` switch to disable Tx of 802.11ax HE information elements
- Add `--host_ssid` switch to use the WLAN Pi's hostname as the SSID
- Add `--logging` switch to increase print verbosity for debugging
- Begin use of `pytest` and `tox` to standardize testing and linting
- Adopt a license, style guide, contributing guidelines, and code of conduct
