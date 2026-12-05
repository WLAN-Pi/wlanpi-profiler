Fix this bug in the repository in the current directory.

fakeAP on mt76 leaves Core's wlanpiN monitor on the profiler's channel

On mt76/mt79xx radios, fakeAP moves Core's `wlanpiN` monitor on the same radio
to the profiler's channel and leaves it there after the profiler exits.
Listen-only runs the same `set freq` and likely does the same (not tested).
The rule is to leave the radio as found.

How it triggers: `stage_interface_fakeap()` / `tune_monitor()` and
`stage_interface_listen_only()` in `profiler/interface.py` run
`iw <if>profiler set freq <f> HT20`. On virtual-monitor drivers (mt76, mt79xx)
mac80211 keeps one monitor channel per radio (`local->monitor_chanreq`), so
setting it on `<if>profiler` also moves `wlanpiN`. `removeVif()` deletes
`<if>profiler` but never restores the old channel.

Observed on an mt7925u `wlan0` with Core's `wlanpi0` on channel 1,
`profiler -i wlan0 -c 36 --fakeap`: after exit, `wlanpi0` is on channel 36
(5180 MHz, 20 MHz) instead of channel 1. Hostapd mode does not set a monitor
channel and left `wlanpi0` on channel 1.

Fix direction: record each up sibling monitor's channel before staging (the
`iw dev` data `_radio_monitors_down()` already walks) and set it back in
`removeVif()`.
