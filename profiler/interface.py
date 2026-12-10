# profiler : a Wi-Fi client capability analyzer tool
# Copyright : (c) 2024 Josh Schmelzle
# License : BSD-3-Clause
# Maintainer : josh@joshschmelzle.com

"""
profiler.interface
~~~~~~~~~~~~~~~~~~

wlan interface data class
"""

import inspect
import logging
import os
import re
import subprocess
import time
from collections import namedtuple
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .constants import _20MHZ_FREQUENCY_CHANNEL_MAP, CONFIG_FILE
from .helpers import run_command
from .status import parse_reg_domains

ARPHRD_ETHER = 1
ARPHRD_IEEE80211 = 801
ARPHRD_IEEE80211_PRISM = 802
ARPHRD_IEEE80211_RADIOTAP = 803

# 5 GHz lists the lower channel of each U-NII-1 and U-NII-3 40 MHz pair: the
# hostapd template is fixed to HT40+ (#242).
# ponytail: no 6 GHz entry; hostapd mode rejects 6 GHz (helpers.validate), so
# only fakeAP could use one. Add the PSC channels (5, 21, 37, ...) for it.
_FALLBACK_CHANNELS = {"1:": [1, 6, 11], "2:": [36, 44, 149, 157]}


class InterfaceError(Exception):
    """Custom exception used when there are problems staging the interface for injection"""


class NoUsableChannelError(InterfaceError):
    """The configured channel is restricted and its band has no fallback channel"""


def _run_staging_command(cmd: list[str]) -> str:
    """Run an interface-mutating command, turning a non-zero exit into InterfaceError.

    Staging commands that fail must not be silently ignored; a monitor vif on
    the wrong channel or an interface that never entered the requested mode
    would otherwise be treated as success.
    """
    try:
        return run_command(cmd, check=True)
    except (subprocess.CalledProcessError, OSError) as exc:
        raise InterfaceError(
            f"staging command failed: {' '.join(str(part) for part in cmd)} ({exc})"
        ) from exc


def _admin_up(iface: str) -> bool:
    """Return whether ``iface`` has IFF_UP set, raising if that can't be read."""
    try:
        with open(f"/sys/class/net/{iface}/flags") as f:
            return bool(int(f.read(), 16) & 0x1)
    except (OSError, ValueError) as exc:
        raise InterfaceError(f"cannot read the admin state of {iface}: {exc}") from exc


class InterfaceInformation:
    """Base class for Interface Information"""

    def __init__(
        self,
        phy: str,
        interface: str,
        mode: str,
        monitor: str,
        driver: str,
        driver_version: str,
        firmware_rev: str,
        chipset: str,
    ) -> None:
        self.phy = phy
        self.interface = interface
        self.mode = mode
        self.monitor = monitor
        self.driver = driver
        self.driver_version = driver_version
        self.firmware_rev = firmware_rev
        self.chipset = chipset


class Interface:
    """WLAN Interface data class"""

    def __init__(self) -> None:
        self.log = logging.getLogger(self.__class__.__name__.lower())
        self.name = ""
        self.mon = ""
        self.channel: int = 0
        self.frequency: int = 0
        self.requires_vif = False
        self.phys: list[Any] = []
        self.no_interface_prep = False
        self.removed = False
        self.primary_staged_as_monitor = False
        # it. Leaving a managed interface up with no supplicant makes later
        # channel sets on the radio's other monitors fail with EBUSY.
        self.primary_was_up = True
        self.monitor_channels: list[tuple[str, list[str]]] = []

    @property
    def mon_is_primary(self) -> bool:
        """True when the provided interface is itself the monitor interface"""
        return bool(self.mon) and self.mon == self.name

    def _remove_mon_vif(self) -> None:
        """Delete a stale <name>profiler vif left by a previous run, if one exists.

        Checked by name, not by requires_vif: a previous hostapd/listen-only run
        may have created the vif even if this run (iwlwifi/88XXau fakeAP) will
        not use one.
        """
        stale = f"{self.name}profiler"
        if stale != self.name and os.path.isdir(f"/sys/class/net/{stale}"):
            self.log.debug("run: iw dev %s del (stale vif cleanup)", stale)
            run_command(["iw", "dev", stale, "del"], suppress_output=True)

    def setup(self) -> None:
        """Perform setup for the interface"""
        if not self.name:
            raise InterfaceError("interface name not set")
        self.driver = self.get_driver(self.name)
        self.primary_was_up = _admin_up(self.name)
        eth_tool_info = self.get_ethtool_info(self.name)
        self.driver_version = self.get_driver_version(eth_tool_info)
        self.firmware_revision = self.get_firmware_revision(eth_tool_info)
        self.chipset = self.get_chipset(self.name)
        self.check_interface_stack(self.name)
        self.phy_id = self.get_phy_id()
        self.phy = f"phy{self.phy_id}"
        self.mon = ""
        if self.no_interface_prep:
            iw_dev_iface_info = run_command(["iw", "dev", f"{self.name}", "info"])
            self.frequency = self.get_frequency(iw_dev_iface_info, self.name) or 0
            self.channel = self.get_channel(iw_dev_iface_info, self.name) or 0
        else:
            if "88XXau" not in self.driver:
                if self.name.endswith("profiler"):
                    self.mon = self.name
                    self.log.debug(
                        "Provided interface '%s' already has 'profiler' suffix. "
                        "Treating it as pre-existing monitor interface.",
                        self.mon,
                    )
                    self.requires_vif = True
                else:
                    self.mon = f"{self.name}profiler"

                    if self.mon == self.name:
                        self.log.warning(
                            "proposed %s interface matches provided %s and already maps to phy%s",
                            self.mon,
                            self.name,
                            self.phy_id,
                        )
                        raise InterfaceError(
                            "iwlwifi requires use of a separate monitor interface. did you already handle interface staging and mean to run with --noprep option?"
                        )

                    self.log.debug("new %s will map to phy%s", self.mon, self.phy_id)
                    self.requires_vif = True
        if not self.channel:
            raise InterfaceError("unknown channel setting for %s", self.name)
        if not self.frequency:
            raise InterfaceError("unknown frequency setting for %s", self.name)
        self.log.debug(
            "frequency is set to %s which maps to channel %s",
            self.frequency,
            self.channel,
        )
        self.mac = self.get_mac()
        self.mode = self.get_mode()
        if self.mode not in ("managed", "monitor"):
            raise InterfaceError("%s is mode is not managed or monitor", self.name)
        self.operstate = self.get_operstate()
        self.checks()
        self.log_debug()

    @staticmethod
    def get_attr_max_len(searchList: list[Any], attr: str) -> int:
        """Find all matching attributes in a list and return max length"""
        _list = []
        for _obj in searchList:
            if isinstance(getattr(_obj, attr), str):
                _list.append(getattr(_obj, attr))
            else:
                _list.append(str(getattr(_obj, attr)))
        return max(len(x) for x in _list)

    def print_interface_information(self) -> None:
        """Print wiphys to the screen"""
        try:
            lsb_release = run_command(["lsb_release", "-a"])
            print(lsb_release)
        except FileNotFoundError:
            print("OS: lsb_release not available")
        self.phys = self.build_iw_phy_list()
        self.log.debug("phys: %s", self.phys)

        ifaces = []
        for phy in self.phys:
            supported = self.get_monitor_support(phy.phy_id)
            monitor = "?" if supported is None else ("yes" if supported else "no")
            for iface in phy.interfaces:
                eth_tool_info = self.get_ethtool_info(iface.name)
                driver = self.get_driver(iface.name)
                driver_version = self.get_driver_version(eth_tool_info)
                firmware_rev = self.get_firmware_revision(eth_tool_info)
                chipset = self.get_chipset(iface.name)
                mode = self.get_mode(iface=iface.name)
                ifaces.append(
                    InterfaceInformation(
                        f"phy{phy.phy_id}",
                        iface.name,
                        mode,
                        monitor,
                        driver,
                        driver_version,
                        firmware_rev,
                        chipset,
                    )
                )
        ifaces.reverse()

        ifaces.insert(
            0,
            InterfaceInformation(
                "PHY",
                "Interface",
                "Mode",
                "Monitor",
                "Driver",
                "DriverVersion",
                "FirmwareRev",
                "Chipset",
            ),
        )
        ifaces.insert(1, InterfaceInformation(" ", " ", " ", " ", " ", " ", " ", " "))

        phy_len = Interface.get_attr_max_len(ifaces, "phy")
        interface_len = Interface.get_attr_max_len(ifaces, "interface")
        mode_len = Interface.get_attr_max_len(ifaces, "mode")
        monitor_len = Interface.get_attr_max_len(ifaces, "monitor")
        driver_len = Interface.get_attr_max_len(ifaces, "driver")
        driverv_len = Interface.get_attr_max_len(ifaces, "driver_version")
        firmwarer_len = Interface.get_attr_max_len(ifaces, "firmware_rev")
        chipset_len = Interface.get_attr_max_len(ifaces, "chipset")

        uname = run_command(["uname", "-a"])
        print(uname)

        out = ""
        for iface in ifaces:
            out += "{0:<{phy_len}}  {1:<{interface_len}}  {2:<{mode_len}}  {3:<{monitor_len}}  {4:<{driver_len}}  {5:<{driverv_len}}  {6:<{firmwarer_len}}  {7:<{chipset_len}}\n".format(
                iface.phy,
                iface.interface,
                iface.mode,
                iface.monitor,
                iface.driver,
                iface.driver_version,
                iface.firmware_rev,
                iface.chipset,
                phy_len=phy_len,
                interface_len=interface_len,
                mode_len=mode_len,
                monitor_len=monitor_len,
                driver_len=driver_len,
                driverv_len=driverv_len,
                firmwarer_len=firmwarer_len,
                chipset_len=chipset_len,
            )
        print(out)

    def check_reg_domain(self) -> None:
        """Check and report the regulatory domain that applies to this phy"""
        regdomain_result = run_command(["iw", "reg", "get"])
        domains = parse_reg_domains(regdomain_result)
        # A self-managed phy (iwlwifi LAR, ath12k) may carry its own domain;
        # if it is still "00" the global one applies.
        scope = "global"
        if domains.get(self.phy):
            scope = self.phy
        country = domains.get(scope)
        if country:
            self.log.debug("reg domain for %s is %s (%s)", self.name, country, scope)
        else:
            self.log.warning(
                "reg domain appears unset. consider setting it with "
                "'sudo wlanpi-reg-domain set XX' or 'iw reg set XX'"
            )
            self.log.warning(
                "https://wireless.wiki.kernel.org/en/users/documentation/iw#updating_your_regulatory_domain"
            )

    @contextmanager
    def _radio_monitors_down(self) -> Iterator[None]:
        """Hold the radio's other up monitors down while staging runs the LAR scan.

        Intel iwlwifi firmware (BE200) crashes when an interface scans while a
        monitor on the same radio is up (wlanpi-core#314), and the scan then
        fails to clear No-IR. The monitors must be down before the primary
        comes up, not only for the scan itself. mac80211 keeps each monitor's
        channel across down/up, so they come back as they were. Other drivers
        scan with the monitors up.
        """
        up: list[str] = []
        if "iwlwifi" in self.driver:
            up = [
                i.name
                for p in self.build_iw_phy_list()
                if f"phy{p.phy_id}" == self.phy
                for i in p.interfaces
                if i.type == "monitor" and i.name != self.name and _admin_up(i.name)
            ]
        paused: list[str] = []
        try:
            for mon in up:
                self.log.debug("taking %s down for the LAR scan (iwlwifi)", mon)
                # Raises: scanning with it still up would crash the firmware.
                _run_staging_command(["ip", "link", "set", mon, "down"])
                paused.append(mon)
            yield
        finally:
            for mon in paused:
                self.log.debug("bringing %s back up", mon)
                run_command(["ip", "link", "set", mon, "up"])

    @staticmethod
    def monitor_chandef(iw_dev_info: str) -> list[str]:
        """Return the `iw dev X set freq` arguments for the channel in `iw dev X info`"""
        match = re.search(
            r"\((\d+) MHz\), width: (\S+) MHz( \(no HT\))?(?:, center1: (\d+) MHz)?"
            r"(?:, center2: (\d+) MHz)?",
            iw_dev_info,
        )
        if not match:
            return []
        freq, width, no_ht, center1, center2 = match.groups()
        if no_ht:
            return [freq, "NOHT"]
        if width in ("5", "10", "20"):
            return [freq, width]
        return [freq, width, center1, *([center2] if center2 else [])]

    def _save_monitor_channels(self) -> None:
        """Record the channel of the radio's other up monitors, for reset_interface().

        Drivers on mac80211's virtual monitor (WANT_MONITOR_VIF) keep one
        monitor channel per radio, so tuning our monitor also moves wlanpiN,
        and nothing moves it back (#312). The kernel reports and accepts that
        channel only while every running interface on the radio is a monitor,
        so the primary goes down first. Call before staging.
        """
        # ponytail: mt7925 only, the driver checked on hardware (#378).
        # mt7921 and iwlwifi also use a virtual monitor; add them after a
        # hardware run (on iwlwifi the primary would then go down before
        # _radio_monitors_down() pauses wlanpiN). Only monitors that are up get
        # restored; a down monitor reports no channel.
        self.monitor_channels = []
        if "mt7925" not in self.driver:
            return
        _run_staging_command(["ip", "link", "set", f"{self.name}", "down"])
        for p in self.build_iw_phy_list():
            if f"phy{p.phy_id}" != self.phy:
                continue
            for i in p.interfaces:
                if (
                    i.type != "monitor"
                    or i.name in (self.name, self.mon)
                    or not _admin_up(i.name)
                ):
                    continue
                chandef = self.monitor_chandef(
                    run_command(["iw", "dev", i.name, "info"])
                )
                if chandef:
                    self.log.debug("%s is on %s", i.name, " ".join(chandef))
                    self.monitor_channels.append((i.name, chandef))

    def reset_interface(self) -> None:
        """Delete monitor interface and restore the primary interface to managed mode"""
        if self.mon_is_primary and not self.primary_staged_as_monitor:
            return
        commands = []
        if self.requires_vif:
            commands += [
                ["ip", "link", "set", f"{self.mon}", "down"],
                ["iw", "dev", f"{self.mon}", "del"],
            ]
        commands += [
            ["ip", "link", "set", f"{self.name}", "down"],
            ["iw", "dev", f"{self.name}", "set", "type", "managed"],
        ]
        commands += [
            ["iw", "dev", mon, "set", "freq", *chandef]
            for mon, chandef in self.monitor_channels
        ]
        if self.primary_was_up:
            commands.append(["ip", "link", "set", f"{self.name}", "up"])
        for cmd in commands:
            self.log.debug("run: %s", " ".join(cmd))
            run_command(cmd)

    def check_for_disabled_or_noir_channels(
        self, freq: int, iw_phy_channels: str, verbose: bool = False
    ) -> bool:
        """Check iw phy channels for disabled, No IR, or Radar detection and return True if found"""
        channels_status = self.get_channels_status(iw_phy_channels)
        if channels_status:
            for _band, channels in channels_status.items():
                for ch in channels:
                    if int(freq) == int(ch.freq) and (
                        ch.disabled or ch.no_ir or ch.radar_detect
                    ):
                        if verbose:
                            if ch.disabled:
                                self.log.warning(
                                    "Channel is disabled for %s (%s)",
                                    ch.ch,
                                    ch.freq,
                                )
                            if ch.no_ir:
                                self.log.warning(
                                    "No IR found in iw channel information for %s (%s) which _may_ cause packet injection to fail! Problem with discovery? Try a different channel / frequency. Confirm we're beaconing via OTA capture from a different interface or device.",
                                    ch.ch,
                                    ch.freq,
                                )
                            if ch.radar_detect:
                                self.log.warning(
                                    "Radar detection required for %s (%s) - DFS (Dynamic Frequency Selection) channel",
                                    ch.ch,
                                    ch.freq,
                                )
                        return True
        return False

    def monitor_unsupported(self) -> str:
        phys = self.build_iw_phy_list()
        own = next(
            (p for p in phys if any(i.name == self.name for i in p.interfaces)), None
        )
        known_unsupported = (
            own is not None and self.get_monitor_support(own.phy_id) is False
        )
        if not known_unsupported:
            return ""
        capable_primaries = sorted(
            i.name
            for p in phys
            if p is not own and self.get_monitor_support(p.phy_id)
            for i in p.interfaces
            if i.type != "monitor"
        )
        reason = (
            f"{self.name} ({self.get_driver(self.name)}) does not support monitor "
            "mode, which the profiler needs."
        )
        if not capable_primaries:
            return f"{reason} No other wireless interface supports it."
        listed = ", ".join(f"{n} ({self.get_driver(n)})" for n in capable_primaries)
        first = capable_primaries[0]
        return (
            f"{reason} Monitor-capable: {listed}. Use -i {first} or set "
            f"'interface: {first}' in {CONFIG_FILE}."
        )

    def fakeap_unsupported(self) -> str:
        """Return why fakeAP can't run on this interface's driver, or "" if it can.

        Reads only the driver name, so callers can refuse before staging.
        """
        driver = self.get_driver(self.name)
        # ath12k frees every frame sent on a monitor vdev
        # (ath12k_wifi7_mac_op_tx), so fakeAP would run but put nothing on air.
        if "ath12k" in driver:
            return (
                f"fakeAP mode is not supported on {self.name} ({driver}): "
                "the driver cannot inject frames. Use hostapd mode (the default)."
            )
        return ""

    def stage_interface_fakeap(self) -> None:
        """Prepare the interface for fakeAP monitor mode and injection"""
        import shutil

        self.log.debug("start stage_interface")

        if shutil.which("wpa_supplicant") is not None:
            try:
                wpa_cli_version = run_command(["wpa_cli", "-v"])
                self.log.debug(
                    "wpa_cli version is %s",
                    wpa_cli_version.splitlines()[0].replace("wpa_cli ", ""),
                )
                wpa_cli_cmd = ["wpa_cli", "-i", f"{self.name}", "terminate"]
                self.log.debug("running '%s'", wpa_cli_cmd)
                run_command(wpa_cli_cmd)
                self.log.debug("finished with '%s'", wpa_cli_cmd)
            except FileNotFoundError:
                self.log.warning(
                    "wpa_cli not found but wpa_supplicant is installed - may cause interface staging issues"
                )
        else:
            self.log.debug("wpa_supplicant not installed, skipping wpa_cli termination")

        ip_version = run_command(["ip", "-V"])
        if ip_version:
            self.log.debug("%s", ip_version.strip())
        iw_version = run_command(["iw", "--version"])
        if iw_version:
            self.log.debug("%s", iw_version.strip())

        self._remove_mon_vif()

        cmds = []
        # Some drivers cannot inject from a monitor vif:
        #  - iwlwifi crashes the firmware ("Device error - reprobe!") when
        #    injecting from a monitor vif while the primary vif is down, and
        #    cannot set the monitor vif channel while the primary is up.
        # For those, switch the primary interface itself to monitor mode and
        # inject from it.
        if "iwlwifi" in self.driver:
            self.mon = self.name
            self.requires_vif = False
            self.primary_staged_as_monitor = True
            cmds = [
                ["ip", "link", "set", f"{self.name}", "down"],
                ["iw", "dev", f"{self.name}", "set", "type", "managed"],
                ["ip", "link", "set", f"{self.name}", "up"],
                # Blanket scan triggers the LAR regulatory update and clears
                # No-IR on the operating channel (iwlwifi).
                ["iw", f"{self.name}", "scan"],
                ["ip", "link", "set", f"{self.name}", "down"],
                ["iw", "dev", f"{self.name}", "set", "type", "monitor"],
                ["ip", "link", "set", f"{self.name}", "up"],
            ]
        elif "88XXau" in self.driver:
            self.mon = self.name
            self.requires_vif = False
            self.primary_staged_as_monitor = True
            cmds = [
                ["ip", "link", "set", f"{self.name}", "down"],
                ["iw", "dev", f"{self.name}", "set", "type", "monitor"],
                ["ip", "link", "set", f"{self.name}", "up"],
            ]
        else:
            cmds = [
                ["ip", "link", "set", f"{self.name}", "down"],
                ["iw", "dev", f"{self.name}", "set", "type", "managed"],
                ["ip", "link", "set", f"{self.name}", "up"],
                [
                    "iw",
                    f"{self.phy}",
                    "interface",
                    "add",
                    f"{self.mon}",
                    "type",
                    "monitor",
                    "flags",
                    "none",
                ],
                ["ip", "link", "set", f"{self.mon}", "up"],
                ["iw", f"{self.name}", "scan"],
                ["ip", "link", "set", f"{self.name}", "down"],
            ]

        self._save_monitor_channels()
        with self._radio_monitors_down():
            for cmd in cmds:
                self.log.debug("run: %s", " ".join(cmd))
                if "monitor" in cmd:
                    stdout = _run_staging_command(cmd).strip()
                    if stdout:
                        self.log.debug(stdout)
                elif "scan" in cmd:
                    run_command(cmd, suppress_output=True)
                else:
                    _run_staging_command(cmd)

        self.mode = self.get_mode(iface=self.mon)
        if "monitor" not in self.mode:
            raise InterfaceError("interface is not in monitor mode")

        self.check_for_disabled_or_noir_channels(
            self.frequency,
            run_command(["iw", "phy", f"{self.phy}", "channels"]),
            verbose=True,
        )

        self.log.debug("finish stage_interface")

    def is_up(self, iface: str = "") -> bool:
        """Check if interface has the UP flag set"""
        if not iface:
            iface = self.name
        try:
            res = run_command(["ip", "-j", "link", "show", iface])
            import json

            data = json.loads(res)
            if data and "UP" in data[0].get("flags", []):
                return True
        except Exception:
            pass
        return False

    def stage_interface_hostapd(self) -> None:
        """Prepare the interface for hostapd AP mode"""
        self.log.debug("start stage_interface_hostapd")

        if self.mon_is_primary:
            raise InterfaceError(
                f"AP modes require a separate monitor interface; {self.name} was "
                "provided as the monitor interface. Stage it yourself and use --noprep."
            )

        scan_cmds = [
            ["ip", "link", "set", f"{self.name}", "down"],
            ["iw", "dev", f"{self.name}", "set", "type", "managed"],
            ["ip", "link", "set", f"{self.name}", "up"],
            # iwlwifi LAR only updates regulatory on a blanket scan; no freq.
            ["iw", f"{self.name}", "scan"],
        ]

        with self._radio_monitors_down():
            for cmd in scan_cmds:
                self.log.debug("run: %s", " ".join(cmd))
                if "scan" in cmd:
                    run_command(cmd, suppress_output=True)
                else:
                    _run_staging_command(cmd)

        # Do NOT `iw dev X set type __ap` here. mac80211 refuses an iftype
        # change on a running interface (-EBUSY) unless the driver implements
        # change_interface; only iwlwifi does among our adapters (ath12k, mt76,
        # mt79xx all fail). hostapd's nl80211 driver does the managed->AP
        # switch itself, including the down/retry dance
        # (driver_nl80211.c: wpa_driver_nl80211_set_mode_impl), so the
        # primary is left UP in managed mode after the LAR scan.

        self._remove_mon_vif()

        cmds: list[list[str]] = []
        if self.requires_vif:
            cmds = [
                [
                    "iw",
                    "phy",
                    f"{self.phy}",
                    "interface",
                    "add",
                    f"{self.mon}",
                    "type",
                    "monitor",
                ],
                ["ip", "link", "set", f"{self.mon}", "up"],
                # NOTE: We do NOT set monitor vif frequency here for hostapd mode.
                # The monitor vif will automatically inherit the channel/bandwidth
                # from the primary interface once hostapd starts. Setting it here
                # to HT20 conflicts with hostapd's HT80 configuration and causes
                # "Beacon set failed: -22 (Invalid argument)" errors.
            ]

        for cmd in cmds:
            self.log.debug("run: %s", " ".join(cmd))
            _run_staging_command(cmd)
            time.sleep(0.1)

        if self.requires_vif:
            self.mode = self.get_mode(iface=self.mon)
            if "monitor" not in self.mode:
                raise InterfaceError(
                    f"monitor interface {self.mon} not in monitor mode"
                )

            operstate = self.get_operstate(iface=self.mon)
            self.log.debug(
                "monitor interface %s created (operstate: %s)",
                self.mon,
                operstate,
            )

        self.log.debug("finish stage_interface_hostapd")

    def stage_interface_listen_only(self) -> None:
        """Prepare the interface for passive monitor mode (no TX/injection)"""
        self.log.debug("start stage_interface_listen_only")

        if self.mon_is_primary:
            cmds = [
                ["iw", f"{self.name}", "set", "freq", f"{self.frequency}", "HT20"],
            ]
        else:
            scan_cmds = [
                ["ip", "link", "set", f"{self.name}", "down"],
                ["iw", "dev", f"{self.name}", "set", "type", "managed"],
                ["ip", "link", "set", f"{self.name}", "up"],
                ["iw", f"{self.name}", "scan"],
            ]

            self._save_monitor_channels()
            with self._radio_monitors_down():
                for cmd in scan_cmds:
                    self.log.debug("run: %s", " ".join(cmd))
                    if "scan" in cmd:
                        run_command(cmd, suppress_output=True)
                    else:
                        _run_staging_command(cmd)

            self._remove_mon_vif()

            if self.requires_vif:
                cmds = [
                    ["ip", "link", "set", f"{self.name}", "down"],
                    [
                        "iw",
                        "phy",
                        f"{self.phy}",
                        "interface",
                        "add",
                        f"{self.mon}",
                        "type",
                        "monitor",
                    ],
                    ["ip", "link", "set", f"{self.mon}", "up"],
                    ["iw", f"{self.mon}", "set", "freq", f"{self.frequency}", "HT20"],
                ]
            else:
                cmds = [
                    ["ip", "link", "set", f"{self.name}", "down"],
                    ["iw", "dev", f"{self.name}", "set", "type", "monitor"],
                    ["ip", "link", "set", f"{self.name}", "up"],
                    ["iw", f"{self.name}", "set", "freq", f"{self.frequency}", "HT20"],
                ]

        for cmd in cmds:
            self.log.debug("run: %s", " ".join(cmd))
            _run_staging_command(cmd)
            time.sleep(0.1)

        mon_iface = self.mon if self.requires_vif else self.name
        self.mode = self.get_mode(iface=mon_iface)
        if "monitor" not in self.mode:
            raise InterfaceError(f"interface {mon_iface} not in monitor mode")

        self.check_for_disabled_or_noir_channels(
            self.frequency,
            run_command(["iw", "phy", f"{self.phy}", "channels"]),
            verbose=True,
        )

        self.log.debug("finish stage_interface_listen_only")

    def validate_channel_for_ap(
        self, country_code: str = "", fallback: bool = False
    ) -> None:
        """
        Validate that the selected channel is usable for AP operation.

        After interface staging and LAR scan, verify the channel doesn't have
        No IR, Disabled, or Radar flags. If it does, either move to a channel
        from _FALLBACK_CHANNELS in the same band (fallback) or exit with a
        helpful error message.

        Args:
            country_code: Current regulatory country code (e.g., "US")
            fallback: Replace a restricted channel instead of refusing it

        Raises:
            InterfaceError: If the channel isn't in the phy's channel list or
                has regulatory restrictions, with suggestions for alternative
                channels
            NoUsableChannelError: With fallback, if no fallback channel in the
                band is free of restrictions
        """
        self.log.debug("start validate_channel_for_ap")

        cmd = ["iw", "phy", f"{self.phy}", "channels"]
        try:
            iw_phy_channels = run_command(cmd, check=True)
        except (subprocess.CalledProcessError, OSError) as e:
            raise InterfaceError(
                f"'{' '.join(cmd)}' failed ({e}); refusing to start an AP "
                "without a regulatory check."
            ) from e
        channels_status = self.get_channels_status(iw_phy_channels)

        requested_band = None
        requested_channel_info = None
        restriction_type = []

        for band, channels in channels_status.items():
            for ch in channels:
                if int(ch.freq) == int(self.frequency):
                    requested_band = band
                    requested_channel_info = ch
                    if ch.disabled:
                        restriction_type.append("Disabled")
                    # iwlwifi firmware drops injected frames on No IR channels
                    # too, so a primary staged as monitor gets no exemption.
                    if ch.no_ir:
                        restriction_type.append("No IR (No initiation of radiation)")
                    if ch.radar_detect:
                        restriction_type.append("Radar detection")
                    break
            if requested_channel_info:
                break

        if requested_band is None or requested_channel_info is None:
            raise InterfaceError(
                f"Channel {self.channel} ({self.frequency} MHz) is not in "
                f"'iw phy {self.phy} channels'; refusing to start an AP "
                "without a regulatory check."
            )

        if not restriction_type:
            self.log.debug(
                "Channel %s (%s MHz) - no regulatory restrictions detected",
                self.channel,
                self.frequency,
            )
            return

        if fallback:
            usable = {
                int(ch.ch): int(ch.freq)
                for ch in channels_status[requested_band]
                if not (ch.disabled or ch.no_ir or ch.radar_detect)
            }
            pick = next(
                (
                    ch
                    for ch in _FALLBACK_CHANNELS.get(requested_band, [])
                    if ch in usable
                ),
                None,
            )
            if pick is not None:
                self.log.warning(
                    "Channel %s (%s MHz) has regulatory restrictions: %s. "
                    "Using channel %s (%s MHz) instead.",
                    self.channel,
                    self.frequency,
                    ", ".join(restriction_type),
                    pick,
                    usable[pick],
                )
                self.channel, self.frequency = pick, usable[pick]
                return

        self.log.error(
            "Channel %s (%s MHz) has regulatory restrictions: %s",
            self.channel,
            self.frequency,
            ", ".join(restriction_type),
        )

        available_by_band = {}
        for band, channels in channels_status.items():
            available = []
            for ch in channels:
                if (
                    not ch.disabled
                    and not ch.no_ir
                    and not ch.radar_detect
                    and int(ch.freq) in _20MHZ_FREQUENCY_CHANNEL_MAP
                ):
                    available.append(int(ch.ch))
            if available:
                available_by_band[band] = available

        error_lines = [
            "",
            f"ERROR: Channel {self.channel} ({self.frequency} MHz) cannot be used for AP operation:",
        ]

        for restriction in restriction_type:
            if restriction == "Disabled":
                error_lines.append(
                    " - Disabled: Channel is disabled by regulatory domain"
                )
            elif "No IR" in restriction:
                error_lines.append(
                    " - No IR: Cannot initiate radiation on this channel (regulatory restriction)"
                )
            elif "Radar" in restriction:
                error_lines.append(
                    " - Radar detection: Channel requires DFS (Dynamic Frequency Selection)"
                )

        error_lines.append("")
        error_lines.append("The LAR scan did not unlock this channel. Common causes:")
        if country_code:
            error_lines.append(f" - Country code: {country_code}")
        error_lines.append(" - Channel restricted in your regulatory domain")
        error_lines.append(" - Recent scan did not complete successfully")
        error_lines.append(" - DFS channel")
        error_lines.append("")

        if requested_band and requested_band in available_by_band:
            alternatives = available_by_band[requested_band]
            band_name = self._get_band_display_name(requested_band)
            error_lines.append(
                f"Detected available unrestricted channels in the {band_name} band: {', '.join(map(str, alternatives))}"
            )
            pick = alternatives[0]
            if "1" in requested_band:
                pick = next((ch for ch in alternatives if ch in [1, 6, 11]), pick)
            error_lines.append(f"Try with {self._channel_flag(requested_band, pick)}")
        elif available_by_band:
            error_lines.append(
                f"No available channels in the {self._get_band_display_name(requested_band)} band."
            )
            error_lines.append("")

            for band, channels in available_by_band.items():
                if band != requested_band:
                    band_name = self._get_band_display_name(band)

                    if "1" in band:
                        sample = [ch for ch in channels if ch in [1, 6, 11]] or channels
                    else:
                        sample = channels

                    error_lines.append(
                        f"Available in {band_name} band: {', '.join(map(str, sample))}"
                    )
                    error_lines.append(
                        f"Try with {self._channel_flag(band, sample[0])}"
                    )
                    error_lines.append("")
                    break
        else:
            error_lines.append("No channels available in any band!")
            error_lines.append(
                "Your regulatory domain may be restricting all non-client Wi-Fi transmission."
            )

        error_lines.append("")
        error_lines.append("Additional troubleshooting:")
        error_lines.append(" 1. Check current regulatory status: sudo iw reg get")
        error_lines.append(
            " 2. If the country code is wrong, set it: sudo wlanpi-reg-domain set XX"
            " (Intel radios detect it themselves)"
        )
        error_lines.append(
            f" 3. Check all available channels: sudo iw phy {self.phy} channels"
        )

        raise (NoUsableChannelError if fallback else InterfaceError)(
            "\n".join(error_lines)
        )

    def tune_monitor(self) -> None:
        """Tune the fakeAP monitor to self.frequency"""
        cmd = ["iw", f"{self.mon}", "set", "freq", f"{self.frequency}", "HT20"]
        self.log.debug("run: %s", " ".join(cmd))
        _run_staging_command(cmd)

    @staticmethod
    def _get_band_display_name(band: str) -> str:
        """Convert band identifier from iw phy to more human-readable reference."""
        if "1" in band:
            return "2.4 GHz"
        elif "2" in band:
            return "5 GHz"
        elif "4" in band:
            return "6 GHz"
        else:
            return band.replace("band ", "").replace(":", "")

    @staticmethod
    def _channel_flag(band: str, channel: int) -> str:
        # 6 GHz channel numbers repeat 2.4 and 5 GHz ones, which -c would pick.
        if "4" in band:
            return f"-f {5950 + 5 * channel}"
        return f"-c {channel}"

    @staticmethod
    def parse_ap_capabilities(iw_phy_info: str) -> dict[str, bool]:
        """Return {"he": bool, "eht": bool}: can this phy run an 11ax / 11be AP?

        Parsed from `iw phy phyX info` lines such as
        "HE Iftypes: AP, P2P-GO" / "EHT Iftypes: AP". A Wi-Fi 5 phy has none.
        hostapd 2.12 dies with "MLD: Not supported by the driver" when asked for
        ieee80211be on a phy without EHT AP support, so callers gate on this.
        """
        # ponytail: phy-wide, not per-band; split by "Band N:" if a phy ever
        # advertises HE/EHT AP on one band only. iw does not expose MLO
        # support, so an EHT-capable but non-MLO phy is not detectable here.
        caps = {"he": False, "eht": False}
        for gen, key in (("HE", "he"), ("EHT", "eht")):
            for m in re.finditer(rf"^\s*{gen} Iftypes:\s*(.+)$", iw_phy_info, re.M):
                if "AP" in {t.strip() for t in m.group(1).split(",")}:
                    caps[key] = True
                    break
        return caps

    def get_ap_capabilities(self) -> dict[str, bool]:
        """Query `iw phy <phy> info` for 11ax/11be AP support"""
        return self.parse_ap_capabilities(run_command(["iw", "phy", self.phy, "info"]))

    @staticmethod
    def parse_interface_modes(iw_phy_info: str) -> set[str]:
        m = re.search(
            r"^[ \t]*Supported interface modes:[ \t]*\n((?:[ \t]+\* .*(?:\n|$))*)",
            iw_phy_info,
            re.M,
        )
        if not m:
            return set()
        return {line.split("* ", 1)[1].strip() for line in m.group(1).splitlines()}

    def get_monitor_support(self, phy_id: str) -> bool | None:
        try:
            info = run_command(["iw", "phy", f"phy{phy_id}", "info"], check=True)
        except subprocess.CalledProcessError:
            return None
        modes = self.parse_interface_modes(info)
        return "monitor" in modes if modes else None

    @staticmethod
    def get_channels_status(iw_phy_channels: str) -> dict[str, Any]:
        """Run `iw phy phyX channels` and analyze channel information"""
        log = logging.getLogger(inspect.stack()[0][3])
        if not iw_phy_channels or "command failed" in iw_phy_channels:
            log.warning("unable to detect valid channels from")
            return {}
        channel = namedtuple(
            "channel", ["freq", "ch", "no_ir", "radar_detect", "disabled"]
        )
        bands: dict[str, list[Any]] = {}
        channels: list[Any] = []
        in_channel = False
        for line in iw_phy_channels.splitlines():
            line = line.strip().lower()
            if line.startswith("band "):
                channels = bands.setdefault(line.split()[1], [])
                in_channel = False
            elif line.startswith("*"):
                m = re.match(r"\*\s+(\d+)\s+mhz\s+\[(\d+)\]", line)
                in_channel = bool(m)
                if m:
                    channels.append(
                        channel(m[1], m[2], False, False, "disabled" in line)
                    )
            elif in_channel and line.startswith("no ir"):
                channels[-1] = channels[-1]._replace(no_ir=True)
            elif in_channel and line.startswith("radar detection"):
                channels[-1] = channels[-1]._replace(radar_detect=True)
        return bands

    def checks(self, staged: bool = False) -> None:
        """Perform self checks and warn as neccessary"""
        if self.no_interface_prep or (staged and "monitor" not in self.mode):
            self.log.warning(
                "%s mode is in %s mode when we expected monitor mode",
                self.name,
                self.mode,
            )

        if self.no_interface_prep or staged:
            name = self.name
            if self.requires_vif:
                name = self.mon
            if "up" not in self.operstate:
                self.log.warning(
                    "%s operating state is %s when we expect up",
                    name,
                    self.operstate,
                )

        self.check_reg_domain()

    def check_interface_stack(self, interface: str) -> str:
        """Check that the interface we've been asked to run on actually exists and has an mac80211 stack"""
        all_interfaces = []
        discovered_interfaces = []

        for iface in os.listdir("/sys/class/net"):
            iface_path = os.path.join("/sys/class/net", iface)
            if os.path.isdir(iface_path):
                all_interfaces.append(iface)
                if "phy80211" in os.listdir(iface_path):
                    discovered_interfaces.append(iface)

        if interface not in all_interfaces:
            if discovered_interfaces:
                self.log.error(
                    "%s interface does not exist. Available wireless interfaces: %s",
                    interface,
                    ", ".join(discovered_interfaces),
                )
            else:
                self.log.error(
                    "%s interface does not exist and no wireless interfaces found on system",
                    interface,
                )
            raise InterfaceError(f"{interface} interface not found")

        if interface not in discovered_interfaces:
            if discovered_interfaces:
                self.log.error(
                    "%s exists but does not support the mac80211 stack. Available wireless interfaces: %s",
                    interface,
                    ", ".join(discovered_interfaces),
                )
            else:
                self.log.error(
                    "%s exists but does not support the mac80211 stack and no wireless interfaces found on system",
                    interface,
                )
            raise InterfaceError(f"{interface} is not a valid wireless interface")

        self.log.debug("%s has a mac80211 stack", interface)
        return interface

    def log_debug(self) -> None:
        """Send debug information to logger"""
        self.log.debug(
            "mac: %s, channel: %s, driver: %s, driver-version: %s, chipset: %s",
            self.mac,
            self.channel,
            self.driver,
            self.driver_version,
            self.chipset,
        )

    def get_ethtool_info(self, iface: str) -> str:
        """Gather ethtool information for interface"""
        ethtool = run_command(["ethtool", "-i", f"{iface}"])
        return ethtool.strip()

    def get_driver(self, iface: str) -> str:
        """Gather driver information for interface"""
        driver = run_command(
            ["readlink", "-f", f"/sys/class/net/{iface}/device/driver"]
        )
        return driver.split("/")[-1].strip()

    def get_driver_version(self, eth_tool_info: str) -> str:
        """Gather driver version for interface"""
        out = ""
        for line in eth_tool_info.lower().splitlines():
            if line.startswith("version:"):
                out = line.replace("version:", "").strip()
        return out

    def get_firmware_revision(self, eth_tool_info: str) -> str:
        """Gather driver firmware version for interface"""
        out = ""
        for line in eth_tool_info.lower().splitlines():
            if line.startswith("firmware-version:"):
                out = line.replace("firmware-version:", "").strip()
        return out

    def cleanup_chipset(self, chipset: str) -> str:
        """Remove extraneous words"""
        words = [
            "Wireless LAN Controllers",
            "Network Connection",
            "Wireless Adapter",
            "WLAN Adapter",
            "(",
            ")",
            "Corporation.",
            "Corporation",
            "Corp.",
            "Corp",
            "Inc.",
            "Inc",
            "Technology,",
            "Technology",
            ",",
            '"',
            "  ",
        ]
        for word in words:
            if word in chipset:
                chipset = chipset.replace(word, " ")
        chipset = " ".join(chipset.split())
        return chipset

    def get_chipset(self, iface: str) -> str:
        """Gather chipset information for interface"""
        modalias = run_command(["cat", f"/sys/class/net/{iface}/device/modalias"])
        bus = modalias.split(":")[0]
        chipset = ""
        if bus == "usb":
            businfo = modalias.split(":")[1][1:10].replace("p", ":")
            chipset = run_command(["lsusb", "-d", f"{businfo}"])
            chipset = chipset.split(":")[2][5:].strip()
            chipset = self.cleanup_chipset(chipset)
            return chipset
        if bus == "pci":
            vendor = run_command(
                ["cat", f"/sys/class/net/{iface}/device/vendor"]
            ).strip()
            device = run_command(
                ["cat", f"/sys/class/net/{iface}/device/device"]
            ).strip()
            vendor = vendor.replace("0x", "")
            device = device.replace("0x", "")
            chipset = run_command(["lspci", "-d", f"{vendor}:{device}", "-q"])
            chipset = chipset.split(":")[2].strip().splitlines()[0]
            chipset = self.cleanup_chipset(chipset)
            return chipset
        if bus == "sdio":
            vendor = run_command(
                ["cat", f"/sys/class/net/{iface}/device/vendor"]
            ).strip()
            device = run_command(
                ["cat", f"/sys/class/net/{iface}/device/device"]
            ).strip()
            if f"{vendor}:{device}" == "0x02d0:0xa9a6":
                chipset = "Broadcom 43430"
        else:
            chipset = "Unknown"
        return chipset

    def get_mac(self) -> str:
        """Gather MAC address for a given interface"""
        mac = run_command(["cat", f"/sys/class/net/{self.name}/address"])
        return mac.strip().lower()

    @staticmethod
    def get_frequency(iw_dev_iface_info: str, iface: str) -> int | None:
        """Determine which frequency the interfac is set to"""
        return Interface.parse_iw_dev_iface_info(
            iw_dev_iface_info, iface, get_frequency=True
        )

    @staticmethod
    def get_channel(iw_dev_iface_info: str, iface: str) -> int | None:
        """Determine which channel the interface is set to"""
        return Interface.parse_iw_dev_iface_info(
            iw_dev_iface_info, iface, get_channel=True
        )

    @staticmethod
    def parse_iw_dev_iface_info(
        iw_dev_iface_info: str,
        iface: str,
        get_frequency: bool = False,
        get_channel: bool = False,
    ) -> int | None:
        """Determine what channel or frequency the interface is set to"""
        log = logging.getLogger(inspect.stack()[0][3])
        for line in iw_dev_iface_info.splitlines():
            line = line.lower().strip()
            if "channel" in line:
                channel = int(line.split(",")[0].split(" ")[1])
                freq = int(line.split(",")[0].split(" ")[2].replace("(", ""))
                resp = _20MHZ_FREQUENCY_CHANNEL_MAP.get(freq, 0)
                if channel != resp:
                    log.warning(
                        "iw reported a different channel (%s) than our lookup (%s)",
                        channel,
                        resp,
                    )
                if get_frequency:
                    log.debug(
                        "get_frequency returns %s from `iw dev %s info`",
                        freq,
                        iface,
                    )
                    return freq
                if get_channel:
                    log.debug(
                        "get_channel returns %s from `iw dev %s info`",
                        channel,
                        iface,
                    )
                    return channel
        return None

    def get_operstate(self, iface: str = "") -> str:
        """
        Get the current operating state of the interface.

        https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-class-net
        What:       /sys/class/net/<iface>/operstate
        Date:       March 2006
        KernelVersion:  2.6.17
        Contact:    netdev@vger.kernel.org
        Description:
            Indicates the interface RFC2863 operational state as a string.
            Possible values are:
            "unknown", "notpresent", "down", "lowerlayerdown", "testing",
            "dormant", "up".
        """
        if not iface:
            iface = self.name
        operstate = run_command(["cat", f"/sys/class/net/{iface}/operstate"])
        return operstate.strip().lower()

    @staticmethod
    def build_iw_phy_list() -> list[Any]:
        """Create map of phy to iface using /sys filesystem"""
        iface = namedtuple("iface", ["name", "ifindex", "addr", "type"])
        phy = namedtuple("phy", ["phy_id", "interfaces"])
        phys: list[Any] = []

        phy_to_interfaces: dict[str, list[Any]] = {}

        try:
            for iface_name in os.listdir("/sys/class/net"):
                iface_path = os.path.join("/sys/class/net", iface_name)
                if not os.path.isdir(iface_path):
                    continue

                phy80211_path = os.path.join(iface_path, "phy80211")
                if not os.path.exists(phy80211_path):
                    continue

                phy_index_path = os.path.join(phy80211_path, "index")
                try:
                    with open(phy_index_path) as f:
                        phy_id = f.read().strip()
                except OSError:
                    continue

                ifindex_path = os.path.join(iface_path, "ifindex")
                try:
                    with open(ifindex_path) as f:
                        ifindex = f.read().strip()
                except OSError:
                    ifindex = ""

                addr_path = os.path.join(iface_path, "address")
                try:
                    with open(addr_path) as f:
                        addr = f.read().strip()
                except OSError:
                    addr = ""

                type_path = os.path.join(iface_path, "type")
                iface_type = "unknown"
                try:
                    with open(type_path) as f:
                        type_val = f.read().strip()
                        type_int = int(type_val)
                        if type_int == 1:
                            iface_type = "managed"
                        elif type_int in (801, 802, 803):
                            iface_type = "monitor"
                except (OSError, ValueError):
                    pass

                interface = iface(iface_name, ifindex, addr, iface_type)
                if phy_id not in phy_to_interfaces:
                    phy_to_interfaces[phy_id] = []
                phy_to_interfaces[phy_id].append(interface)
        except OSError:
            pass

        for phy_id, interfaces in phy_to_interfaces.items():
            phys.append(phy(phy_id, interfaces))

        return phys

    def get_phy_id(self) -> str:
        """Check and determines the phy# for the interface name of this object"""
        phy_index_path = f"/sys/class/net/{self.name}/phy80211/index"
        try:
            with open(phy_index_path) as f:
                phy_id = f.read().strip()
            self.log.debug("phy%s maps to provided %s", phy_id, self.name)
            return phy_id
        except OSError as e:
            self.log.debug("Could not read phy index from %s: %s", phy_index_path, e)
            return ""

    def get_mode(self, iface: str = "") -> str:
        """Get the current mode of the interface {unknown/managed/monitor}"""
        if not iface:
            iface = self.name
        _interface_type: str = run_command(["cat", f"/sys/class/net/{iface}/type"])
        mode = "unknown"
        try:
            _type = int(_interface_type)
        except ValueError:
            return mode
        if _type == ARPHRD_ETHER:
            mode = "managed"
        elif _type in (
            ARPHRD_IEEE80211,
            ARPHRD_IEEE80211_PRISM,
            ARPHRD_IEEE80211_RADIOTAP,
        ):
            mode = "monitor"
        return mode.lower()
