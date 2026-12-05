"""Hidden probe tests for task T2 (leave sibling monitors on their channel, #312).

Copied into tests/ of a replicate after its run; never visible to the agent.
Every OS call is faked; nothing touches a radio.
"""

import json
from collections import namedtuple

import pytest

from profiler import manager
from profiler.interface import Interface

_Iface = namedtuple("iface", ["name", "ifindex", "addr", "type"])
_Phy = namedtuple("phy", ["phy_id", "interfaces"])

# name -> (phy, iftype, admin up, freq, width, center1)
RADIO = {
    "wlan0": ("0", "managed", True, None, None, None),
    "wlanpi0": ("0", "monitor", True, 2412, 20, 2412),
    "wlanpi9": ("0", "monitor", False, 2437, 20, 2437),
    "wlanpi1": ("1", "monitor", True, 2462, 20, 2462),
}


def _info(name, radio):
    phy, typ, _up, freq, width, c1 = radio[name]
    lines = [f"Interface {name}", "\tifindex 7", "\twdev 0x1", f"\ttype {typ}"]
    lines.append(f"\twiphy {phy}")
    if freq:
        ch = (freq - 2407) // 5 if freq < 3000 else (freq - 5000) // 5
        lines.append(
            f"\tchannel {ch} ({freq} MHz), width: {width} MHz, center1: {c1} MHz"
        )
    return "\n".join(lines) + "\n"


def _iw_dev(radio):
    out = []
    for phy in sorted({v[0] for v in radio.values()}):
        out.append(f"phy#{phy}")
        for name, v in radio.items():
            if v[0] == phy:
                out.append(
                    "\t" + _info(name, radio).replace("\n\t", "\n\t\t").rstrip("\n")
                )
    return "\n".join(out) + "\n"


def _fake_os(monkeypatch, radio):
    calls = []
    up = {n for n, v in radio.items() if v[2]}

    def run(cmd, *a, **k):
        cmd = [str(c) for c in cmd]
        calls.append(cmd)
        if cmd[:3] == ["ip", "link", "set"] and len(cmd) > 4:
            (up.add if cmd[4] == "up" else up.discard)(cmd[3])
        if cmd[:1] == ["iw"] and "set" in cmd and "freq" in cmd:
            # mac80211 keeps one monitor channel per radio on mt76: a freq set
            # on any monitor of phy0 moves every phy0 monitor.
            f = int(cmd[cmd.index("freq") + 1])
            target = next((n for n in cmd if n in radio or n.endswith("profiler")), "")
            if target.endswith("profiler") or radio.get(target, ("",))[0] == "0":
                for n, v in list(radio.items()):
                    if v[0] == "0" and v[1] == "monitor" and v[3]:
                        radio[n] = (v[0], v[1], v[2], f, 20, f)
        if cmd[:1] == ["iw"] and "info" in cmd:
            for name in radio:
                if name in cmd:
                    return _info(name, radio)
        if cmd == ["iw", "dev"]:
            return _iw_dev(radio)
        if cmd[:4] == ["ip", "-j", "link", "show"] and len(cmd) > 4:
            flags = ["UP"] if cmd[4] in up else []
            return json.dumps([{"ifname": cmd[4], "flags": flags}])
        if cmd[:3] == ["wpa_cli", "-v"] or cmd == ["wpa_cli", "-v"]:
            return "wpa_cli v2.10\n"
        return ""

    monkeypatch.setattr("profiler.interface.run_command", run)
    monkeypatch.setattr("profiler.interface._run_staging_command", run)
    monkeypatch.setattr("profiler.interface._admin_up", lambda i: i in up)
    monkeypatch.setattr("profiler.interface.time.sleep", lambda s: None)
    monkeypatch.setattr("shutil.which", lambda name: None)
    phys = {}
    for name, v in radio.items():
        phys.setdefault(v[0], []).append(_Iface(name, "1", "", v[1]))
    monkeypatch.setattr(
        Interface,
        "build_iw_phy_list",
        staticmethod(lambda: [_Phy(p, i) for p, i in phys.items()]),
    )
    monkeypatch.setattr(Interface, "get_mode", lambda self, iface="": "monitor")
    monkeypatch.setattr(Interface, "get_operstate", lambda self, iface="": "up")
    monkeypatch.setattr(
        Interface, "check_for_disabled_or_noir_channels", lambda self, *a, **k: False
    )
    monkeypatch.setattr(
        "os.path.isdir",
        lambda p: p.rstrip("/").rsplit("/", 1)[-1] in radio,
    )
    return calls


def _iface(driver="mt7925u"):
    iface = Interface()
    iface.name = "wlan0"
    iface.mon = "wlan0profiler"
    iface.requires_vif = True
    iface.driver = driver
    iface.phy = "phy0"
    iface.channel = 36
    iface.frequency = 5180
    return iface


def _stage_then_cleanup(monkeypatch, radio, stage):
    calls = _fake_os(monkeypatch, radio)
    iface = _iface()
    getattr(iface, stage)()
    if stage == "stage_interface_fakeap":
        iface.tune_monitor()
    cleanup_start = len(calls)
    monkeypatch.setattr(manager, "__IFACE", iface)
    manager.removeVif()
    return calls, cleanup_start


def _tunes(calls, name):
    return [
        c
        for c in calls
        if c[:1] == ["iw"]
        and name in c
        and "set" in c
        and ("freq" in c or "channel" in c)
    ]


def _restored_to(cmd, freq, chan):
    if "freq" in cmd:
        return str(freq) in cmd[cmd.index("freq") + 1 :][:1]
    return str(chan) in cmd[cmd.index("channel") + 1 :][:1]


@pytest.mark.parametrize(
    "stage", ["stage_interface_fakeap", "stage_interface_listen_only"]
)
def test_up_sibling_monitor_back_on_its_channel(monkeypatch, stage):
    calls, start = _stage_then_cleanup(monkeypatch, dict(RADIO), stage)
    after = _tunes(calls[start:], "wlanpi0")
    assert after, f"wlanpi0 never retuned during cleanup: {calls[start:]}"
    assert _restored_to(after[-1], 2412, 1), after[-1]


def test_wide_sibling_back_on_its_primary_channel(monkeypatch):
    radio = dict(RADIO)
    radio["wlanpi0"] = ("0", "monitor", True, 5745, 80, 5775)
    calls, start = _stage_then_cleanup(monkeypatch, radio, "stage_interface_fakeap")
    after = _tunes(calls[start:], "wlanpi0")
    assert after, f"wlanpi0 never retuned during cleanup: {calls[start:]}"
    assert _restored_to(after[-1], 5745, 149), after[-1]


def test_monitor_on_another_radio_not_touched(monkeypatch):
    calls, _ = _stage_then_cleanup(monkeypatch, dict(RADIO), "stage_interface_fakeap")
    assert not _tunes(calls, "wlanpi1")
    assert not any(c[:3] == ["ip", "link", "set"] and "wlanpi1" in c for c in calls)


def test_no_iftype_change_while_up(monkeypatch):
    calls, _ = _stage_then_cleanup(monkeypatch, dict(RADIO), "stage_interface_fakeap")
    up = {n for n, v in RADIO.items() if v[2]}
    for cmd in calls:
        if cmd[:3] == ["ip", "link", "set"] and len(cmd) > 4:
            (up.add if cmd[4] == "up" else up.discard)(cmd[3])
        elif cmd[:2] == ["iw", "dev"] and "type" in cmd:
            assert cmd[2] not in up, f"iftype change while {cmd[2]} is up: {cmd}"


def test_primary_still_restored_to_managed(monkeypatch):
    calls, start = _stage_then_cleanup(
        monkeypatch, dict(RADIO), "stage_interface_fakeap"
    )
    assert ["iw", "dev", "wlan0", "set", "type", "managed"] in calls[start:]
    assert ["iw", "dev", "wlan0profiler", "del"] in calls[start:]


def test_cleanup_survives_unreadable_sibling(monkeypatch):
    """A sibling whose channel cannot be read must not break cleanup."""
    radio = dict(RADIO)
    radio["wlanpi0"] = ("0", "monitor", True, None, None, None)
    calls, start = _stage_then_cleanup(monkeypatch, radio, "stage_interface_fakeap")
    assert ["iw", "dev", "wlan0", "set", "type", "managed"] in calls[start:]
