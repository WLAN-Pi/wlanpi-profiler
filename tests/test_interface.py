import re
import subprocess

import pytest

from profiler.interface import Interface


class TestInterface:
    def test_parsing_iw_dev_wlan0_info(self):
        iw_dev_wlan0_info = """
        Interface wlan0
        ifindex 5
        wdev 0x1
        addr 70:cd:0d:bf:1f:08
        type managed
        wiphy 0
        txpower 0.00 dBm
        multicast TXQ:
                qsz-byt qsz-pkt flows   drops   marks   overlmt hashcol tx-bytes        tx-packets
                0       0       0       0       0       0       0       0               0
        """

        freq = Interface.get_frequency(iw_dev_wlan0_info, "wlan0")
        assert freq is None
        ch = Interface.get_channel(iw_dev_wlan0_info, "wlan0")
        assert ch is None

    def test_parsing_iw_dev_mon0_info(self):
        iw_dev_mon0_info = """
        Interface mon0
        ifindex 24
        wdev 0xd
        addr 70:cd:0d:bf:1f:08
        type monitor
        wiphy 0
        channel 36 (5180 MHz), width: 20 MHz, center1: 5180 MHz
        txpower 0.00 dBm
        """

        freq = Interface.get_frequency(iw_dev_mon0_info, "mon0")
        assert freq == 5180
        ch = Interface.get_channel(iw_dev_mon0_info, "mon0")
        assert ch == 36

    def test_parsing_iw_dev_6e_mon0_info(self):
        iw_dev_6e_mon0_info = """
        Interface mon0
        ifindex 25
        wdev 0xe
        addr 70:cd:0d:bf:1f:08
        type monitor
        wiphy 0
        channel 69 (6295 MHz), width: 20 MHz, center1: 6295 MHz
        txpower 0.00 dBm
        """

        freq = Interface.get_frequency(iw_dev_6e_mon0_info, "mon0")
        assert freq == 6295
        ch = Interface.get_channel(iw_dev_6e_mon0_info, "mon0")
        assert ch == 69

    def test_get_channels_status(self):
        iw_phy_ax210_channels = """Band 1:
                * 2412 MHz [1]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40+
                * 2417 MHz [2]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40+
                * 2422 MHz [3]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40+
                * 2427 MHz [4]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40+
                * 2432 MHz [5]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2437 MHz [6]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2442 MHz [7]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2447 MHz [8]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2452 MHz [9]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2457 MHz [10]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40-
                * 2462 MHz [11]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40-
                * 2467 MHz [12]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40-
                * 2472 MHz [13]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40-
                * 2484 MHz [14] (disabled)
        Band 2:
                * 5180 MHz [36]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40+ VHT80 VHT160
                * 5200 MHz [40]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40- VHT80 VHT160
                * 5220 MHz [44]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40+ VHT80 VHT160
                * 5240 MHz [48]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40- VHT80 VHT160
                * 5260 MHz [52]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5280 MHz [56]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5300 MHz [60]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5320 MHz [64]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5340 MHz [68] (disabled)
                * 5360 MHz [72] (disabled)
                * 5380 MHz [76] (disabled)
                * 5400 MHz [80] (disabled)
                * 5420 MHz [84] (disabled)
                * 5440 MHz [88] (disabled)
                * 5460 MHz [92] (disabled)
                * 5480 MHz [96] (disabled)
                * 5500 MHz [100]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5520 MHz [104]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5540 MHz [108]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5560 MHz [112]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5580 MHz [116]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5600 MHz [120]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5620 MHz [124]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5640 MHz [128]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80 VHT160
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5660 MHz [132]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5680 MHz [136]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5700 MHz [140]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40+ VHT80
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5720 MHz [144]
                Maximum TX power: 22.0 dBm
                No IR
                Radar detection
                Channel widths: 20MHz HT40- VHT80
                DFS state: usable (for 934 sec)
                DFS CAC time: 60000 ms
                * 5745 MHz [149]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40+ VHT80
                * 5765 MHz [153]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40- VHT80
                * 5785 MHz [157]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40+ VHT80
                * 5805 MHz [161]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz HT40- VHT80
                * 5825 MHz [165]
                Maximum TX power: 22.0 dBm
                No IR
                Channel widths: 20MHz
                * 5845 MHz [169] (disabled)
                * 5865 MHz [173] (disabled)
                * 5885 MHz [177] (disabled)
                * 5905 MHz [181] (disabled)
        Band 4:
                * 5955 MHz [1] (disabled)
                * 5975 MHz [5] (disabled)
                * 5995 MHz [9] (disabled)
                * 6015 MHz [13] (disabled)
                * 6035 MHz [17] (disabled)
                * 6055 MHz [21] (disabled)
                * 6075 MHz [25] (disabled)
                * 6095 MHz [29] (disabled)
                * 6115 MHz [33] (disabled)
                * 6135 MHz [37] (disabled)
                * 6155 MHz [41] (disabled)
                * 6175 MHz [45] (disabled)
                * 6195 MHz [49] (disabled)
                * 6215 MHz [53] (disabled)
                * 6235 MHz [57] (disabled)
                * 6255 MHz [61] (disabled)
                * 6275 MHz [65] (disabled)
                * 6295 MHz [69] (disabled)
                * 6315 MHz [73] (disabled)
                * 6335 MHz [77] (disabled)
                * 6355 MHz [81] (disabled)
                * 6375 MHz [85] (disabled)
                * 6395 MHz [89] (disabled)
                * 6415 MHz [93] (disabled)
                * 6435 MHz [97] (disabled)
                * 6455 MHz [101] (disabled)
                * 6475 MHz [105] (disabled)
                * 6495 MHz [109] (disabled)
                * 6515 MHz [113] (disabled)
                * 6535 MHz [117] (disabled)
                * 6555 MHz [121] (disabled)
                * 6575 MHz [125] (disabled)
                * 6595 MHz [129] (disabled)
                * 6615 MHz [133] (disabled)
                * 6635 MHz [137] (disabled)
                * 6655 MHz [141] (disabled)
                * 6675 MHz [145] (disabled)
                * 6695 MHz [149] (disabled)
                * 6715 MHz [153] (disabled)
                * 6735 MHz [157] (disabled)
                * 6755 MHz [161] (disabled)
                * 6775 MHz [165] (disabled)
                * 6795 MHz [169] (disabled)
                * 6815 MHz [173] (disabled)
                * 6835 MHz [177] (disabled)
                * 6855 MHz [181] (disabled)
                * 6875 MHz [185] (disabled)
                * 6895 MHz [189] (disabled)
                * 6915 MHz [193] (disabled)
                * 6935 MHz [197] (disabled)
                * 6955 MHz [201] (disabled)
                * 6975 MHz [205] (disabled)
                * 6995 MHz [209] (disabled)
                * 7015 MHz [213] (disabled)
                * 7035 MHz [217] (disabled)
                * 7055 MHz [221] (disabled)
                * 7075 MHz [225] (disabled)
                * 7095 MHz [229] (disabled)
                * 7115 MHz [233] (disabled)
        """

        iw_phy_mt76x2u_channels = """Band 1:
                * 2412 MHz [1]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40+
                * 2417 MHz [2]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40+
                * 2422 MHz [3]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40+
                * 2427 MHz [4]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40+
                * 2432 MHz [5]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2437 MHz [6]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2442 MHz [7]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40- HT40+
                * 2447 MHz [8]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40-
                * 2452 MHz [9]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40-
                * 2457 MHz [10]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40-
                * 2462 MHz [11]
                Maximum TX power: 21.0 dBm
                Channel widths: 20MHz HT40-
                * 2467 MHz [12] (disabled)
                * 2472 MHz [13] (disabled)
                * 2484 MHz [14] (disabled)
        Band 2:
                * 5180 MHz [36]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40+ VHT80
                * 5200 MHz [40]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+ VHT80
                * 5220 MHz [44]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+ VHT80
                * 5240 MHz [48]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+ VHT80
                * 5260 MHz [52]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5280 MHz [56]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5300 MHz [60]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5320 MHz [64]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5500 MHz [100]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5520 MHz [104]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5540 MHz [108]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5560 MHz [112]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5580 MHz [116]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5600 MHz [120]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5620 MHz [124]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5640 MHz [128]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5660 MHz [132]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5680 MHz [136]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5700 MHz [140]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- HT40+ VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5720 MHz [144]
                Maximum TX power: 22.0 dBm
                Radar detection
                Channel widths: 20MHz HT40- VHT80
                DFS state: usable (for 8743 sec)
                DFS CAC time: 60000 ms
                * 5745 MHz [149]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40+ VHT80
                * 5765 MHz [153]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+ VHT80
                * 5785 MHz [157]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+ VHT80
                * 5805 MHz [161]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- HT40+ VHT80
                * 5825 MHz [165]
                Maximum TX power: 22.0 dBm
                Channel widths: 20MHz HT40- VHT80
                * 5845 MHz [169] (disabled)
                * 5865 MHz [173] (disabled)
        """

        channels = Interface.get_channels_status(iw_phy_ax210_channels)
        assert len(channels) == 3
        for _band, band_channels in channels.items():
            for channel in band_channels:
                if channel.freq == "6295":
                    assert True
                    assert channel.ch == "69"

        channels = Interface.get_channels_status(iw_phy_mt76x2u_channels)
        assert len(channels) == 2


BAND_BOUNDARY_CHANNELS = """Band 1:
    * 2472 MHz [13]
      Maximum TX power: 22.0 dBm
      No IR
    * 2484 MHz [14] (disabled)
Band 2:
    * 5180 MHz [36] (disabled)
    * 5200 MHz [40]
      No IR
    * 5260 MHz [52]
      No IR
      Radar detection
Band 4:
    * 5955 MHz [1]
    * 5975 MHz [5]"""


def test_channel_flags_do_not_cross_band_boundaries():
    flags = {
        (band, c.ch): (c.no_ir, c.radar_detect, c.disabled)
        for band, chs in Interface.get_channels_status(BAND_BOUNDARY_CHANNELS).items()
        for c in chs
    }
    assert flags == {
        ("1:", "13"): (True, False, False),
        ("1:", "14"): (False, False, True),
        ("2:", "36"): (False, False, True),
        ("2:", "40"): (True, False, False),
        ("2:", "52"): (True, True, False),
        ("4:", "1"): (False, False, False),
        ("4:", "5"): (False, False, False),
    }


@pytest.mark.parametrize("freq, refused", [(5180, True), (5260, True), (5955, False)])
def test_ap_channel_validation_uses_own_band_flags(monkeypatch, freq, refused):
    from profiler.interface import InterfaceError

    monkeypatch.setattr(
        "profiler.interface.run_command", lambda cmd, *a, **k: BAND_BOUNDARY_CHANNELS
    )
    iface = Interface()
    iface.phy, iface.frequency = "phy0", freq
    if refused:
        with pytest.raises(InterfaceError):
            iface.validate_channel_for_ap()
    else:
        iface.validate_channel_for_ap()


def test_ap_channel_validation_refuses_no_ir_for_primary_as_monitor(monkeypatch):
    from profiler.interface import InterfaceError

    monkeypatch.setattr(
        "profiler.interface.run_command", lambda cmd, *a, **k: BAND_BOUNDARY_CHANNELS
    )
    iface = Interface()
    iface.phy, iface.frequency = "phy0", 5200
    iface.primary_staged_as_monitor = True
    with pytest.raises(InterfaceError, match="No IR"):
        iface.validate_channel_for_ap()


@pytest.mark.parametrize(
    "iw_output",
    [
        BAND_BOUNDARY_CHANNELS,
        "",
        "completed process return code is non-zero with no stdout or stderr",
        "command failed: No such device (-19)",
        "Band 1:\n",
    ],
)
def test_ap_channel_validation_refuses_unlisted_frequency(monkeypatch, iw_output):
    from profiler.interface import InterfaceError

    monkeypatch.setattr(
        "profiler.interface.run_command", lambda cmd, *a, **k: iw_output
    )
    iface = Interface()
    iface.phy, iface.frequency = "phy0", 2437
    with pytest.raises(InterfaceError, match="2437 MHz"):
        iface.validate_channel_for_ap()


def test_malformed_channel_line_is_skipped_with_its_flags():
    iw = (
        "Band 2:\n* 5180 MHz [36]\n* garbage\nNo IR\nRadar detection\n* 5200 MHz [40]\n"
    )
    chs = Interface.get_channels_status(iw)["2:"]
    assert [(c.ch, c.no_ir, c.radar_detect) for c in chs] == [
        ("36", False, False),
        ("40", False, False),
    ]


@pytest.mark.parametrize(
    "error",
    [
        subprocess.CalledProcessError(1, "iw", output=BAND_BOUNDARY_CHANNELS[:60]),
        FileNotFoundError("iw"),
    ],
)
def test_ap_channel_validation_refuses_when_iw_fails(monkeypatch, error):
    from profiler.interface import InterfaceError

    def fail(cmd, *a, **k):
        raise error

    monkeypatch.setattr("profiler.interface.run_command", fail)
    iface = Interface()
    iface.phy, iface.frequency = "phy0", 2472
    with pytest.raises(InterfaceError, match="refusing to start"):
        iface.validate_channel_for_ap()


def test_alternative_suggestion_without_1_6_11(monkeypatch):
    from profiler.interface import InterfaceError

    iw = "Band 1:\n* 2417 MHz [2]\n* 2437 MHz [6]\nNo IR\nBand 2:\n* 5180 MHz [36]\nNo IR\n"
    monkeypatch.setattr("profiler.interface.run_command", lambda cmd, *a, **k: iw)
    iface = Interface()
    iface.phy, iface.channel, iface.frequency = "phy0", 36, 5180
    with pytest.raises(InterfaceError, match="-c 2"):
        iface.validate_channel_for_ap()


@pytest.mark.parametrize(
    "iw,suggested",
    [
        ("Band 2:\n* 5180 MHz [36]\nNo IR\n* 5745 MHz [149]\n", "-c 149"),
        ("Band 1:\n* 2412 MHz [1]\nBand 2:\n* 5180 MHz [36]\nNo IR\n", "-c 1"),
        ("Band 2:\n* 5180 MHz [36]\nNo IR\nBand 4:\n* 5975 MHz [5]\n", "-f 5975"),
    ],
)
def test_alternative_suggestion_is_a_valid_argument(monkeypatch, iw, suggested):
    from profiler import helpers
    from profiler.interface import InterfaceError

    monkeypatch.setattr("profiler.interface.run_command", lambda cmd, *a, **k: iw)
    iface = Interface()
    iface.phy, iface.channel, iface.frequency = "phy1", 36, 5180
    with pytest.raises(InterfaceError) as e:
        iface.validate_channel_for_ap()
    error = str(e.value)
    assert re.search(r"Try with (.+)", error)[1] == suggested
    assert "iw phy phy1 channels" in error
    args = helpers.setup_parser().parse_args(suggested.split())
    assert args.channel or args.frequency


GB_INTEL_5GHZ = (
    "Band 2:\n* 5180 MHz [36]\nNo IR\n* 5200 MHz [40]\nNo IR\n"
    "* 5260 MHz [52]\nNo IR\nRadar detection\n"
    "* 5745 MHz [149]\n* 5765 MHz [153]\n* 5825 MHz [165]\n"
)


@pytest.mark.parametrize(
    "iw,requested,expected",
    [
        (GB_INTEL_5GHZ, (36, 5180), (149, 5745)),
        (
            "Band 2:\n* 5180 MHz [36]\n* 5260 MHz [52]\nRadar detection\n",
            (52, 5260),
            (36, 5180),
        ),
        (
            "Band 1:\n* 2412 MHz [1]\nNo IR\n* 2437 MHz [6]\n* 2472 MHz [13]\nNo IR\n",
            (13, 2472),
            (6, 2437),
        ),
    ],
)
def test_restricted_channel_falls_back_in_band(monkeypatch, iw, requested, expected):
    monkeypatch.setattr("profiler.interface.run_command", lambda cmd, *a, **k: iw)
    iface = Interface()
    iface.phy, (iface.channel, iface.frequency) = "phy0", requested
    iface.validate_channel_for_ap(fallback=True)
    assert (iface.channel, iface.frequency) == expected


@pytest.mark.parametrize(
    "iw,requested",
    [
        ("Band 2:\n* 5180 MHz [36]\nNo IR\n* 5825 MHz [165]\n", (36, 5180)),
        ("Band 2:\n* 5180 MHz [36]\nNo IR\n* 5200 MHz [40]\n", (36, 5180)),
        ("Band 1:\n* 2412 MHz [1]\nBand 2:\n* 5180 MHz [36]\nNo IR\n", (36, 5180)),
        ("Band 4:\n* 5955 MHz [1]\nNo IR\n* 5975 MHz [5]\n", (1, 5955)),
    ],
    ids=["only 165 is free", "only 40 is free", "only another band is free", "6 GHz"],
)
def test_fallback_without_a_candidate_is_refused(monkeypatch, iw, requested):
    from profiler.interface import NoUsableChannelError

    monkeypatch.setattr("profiler.interface.run_command", lambda cmd, *a, **k: iw)
    iface = Interface()
    iface.phy, (iface.channel, iface.frequency) = "phy0", requested
    with pytest.raises(NoUsableChannelError):
        iface.validate_channel_for_ap(fallback=True)
    assert (iface.channel, iface.frequency) == requested


def test_restricted_channel_is_refused_without_fallback(monkeypatch):
    from profiler.interface import InterfaceError, NoUsableChannelError

    monkeypatch.setattr(
        "profiler.interface.run_command", lambda cmd, *a, **k: GB_INTEL_5GHZ
    )
    iface = Interface()
    iface.phy, iface.channel, iface.frequency = "phy0", 36, 5180
    with pytest.raises(InterfaceError) as e:
        iface.validate_channel_for_ap()
    assert not isinstance(e.value, NoUsableChannelError)
    assert (iface.channel, iface.frequency) == (36, 5180)


def test_tune_monitor_sets_the_monitor_frequency(monkeypatch):
    calls = []
    monkeypatch.setattr("profiler.interface._run_staging_command", calls.append)
    iface = Interface()
    iface.mon, iface.frequency = "wlan0profiler", 5745
    iface.tune_monitor()
    assert calls == [["iw", "wlan0profiler", "set", "freq", "5745", "HT20"]]


class TestRunStagingCommand:
    """Staging commands must fail loudly (phase 0)."""

    def test_nonzero_raises_interface_error(self):
        from profiler.interface import InterfaceError, _run_staging_command

        with pytest.raises(InterfaceError):
            _run_staging_command(["false"])

    def test_missing_binary_raises_interface_error(self):
        from profiler.interface import InterfaceError, _run_staging_command

        with pytest.raises(InterfaceError):
            _run_staging_command(["profiler-definitely-missing-binary-xyz"])


class TestMonIsPrimary:
    """A provided <iface>profiler is treated as the monitor, not staged over."""

    def test_mon_is_primary_detected(self):
        iface = Interface()
        iface.name = "wlan0profiler"
        iface.mon = "wlan0profiler"
        iface.requires_vif = True
        assert iface.mon_is_primary is True

    def test_separate_mon_not_primary(self):
        iface = Interface()
        iface.name = "wlan0"
        iface.mon = "wlan0profiler"
        iface.requires_vif = True
        assert iface.mon_is_primary is False

    def test_remove_mon_vif_skips_primary(self, monkeypatch):
        """Only a real /sys/class/net/<name>profiler is deleted; the provided
        wlan0profiler itself is never a candidate."""
        calls = []
        monkeypatch.setattr(
            "profiler.interface.run_command", lambda cmd, *a, **k: calls.append(cmd)
        )
        monkeypatch.setattr(
            "profiler.interface.os.path.isdir",
            lambda p: p == "/sys/class/net/wlan0profiler",
        )

        iface = Interface()
        iface.name = "wlan0profiler"
        iface.mon = "wlan0profiler"
        iface.requires_vif = True
        iface._remove_mon_vif()
        assert calls == []

    def test_reset_interface_skips_primary(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            "profiler.interface.run_command", lambda *a, **k: calls.append(a)
        )

        iface = Interface()
        iface.name = "wlan0profiler"
        iface.mon = "wlan0profiler"
        iface.requires_vif = True
        iface.reset_interface()
        assert calls == []

    def test_stage_fakeap_uses_primary_as_monitor_for_iwlwifi(self, monkeypatch):
        monkeypatch.setattr("profiler.interface._run_staging_command", lambda cmd: "")
        monkeypatch.setattr(
            "profiler.interface.run_command", lambda *a, **k: "wpa_cli v2.10\n"
        )
        monkeypatch.setattr(Interface, "get_mode", lambda self, iface="": "monitor")
        monkeypatch.setattr(
            Interface,
            "check_for_disabled_or_noir_channels",
            lambda self, *a, **k: False,
        )

        iface = Interface()
        iface.name = "wlan0"
        iface.mon = "wlan0profiler"
        iface.requires_vif = True
        iface.driver = "iwlwifi"
        iface.phy = "phy0"
        iface.channel = 36
        iface.frequency = 5180
        monkeypatch.setattr(Interface, "build_iw_phy_list", staticmethod(lambda: []))
        iface.stage_interface_fakeap()

        assert iface.mon == "wlan0"
        assert iface.requires_vif is False
        assert iface.primary_staged_as_monitor is True


def _record_staging(monkeypatch, iface, get_mode="monitor", real_remove_vif=False):
    """Capture every command a stage_* method would run; nothing touches the OS."""
    calls: list[list[str]] = []
    monkeypatch.setattr(
        "profiler.interface._run_staging_command", lambda cmd: calls.append(cmd) or ""
    )
    monkeypatch.setattr(
        "profiler.interface.run_command",
        lambda cmd, *a, **k: calls.append(cmd) or "wpa_cli v2.10\n",
    )
    if real_remove_vif:
        monkeypatch.setattr("profiler.interface.os.path.isdir", lambda p: True)
    else:
        monkeypatch.setattr(Interface, "_remove_mon_vif", lambda self: None)
    monkeypatch.setattr(Interface, "get_mode", lambda self, iface="": get_mode)
    monkeypatch.setattr(Interface, "get_operstate", lambda self, iface="": "unknown")
    monkeypatch.setattr(
        Interface, "check_for_disabled_or_noir_channels", lambda self, *a, **k: False
    )
    monkeypatch.setattr("profiler.interface.time.sleep", lambda s: None)
    monkeypatch.setattr(Interface, "build_iw_phy_list", staticmethod(lambda: []))
    return calls


def _iface(driver):
    iface = Interface()
    iface.name = "wlan0"
    iface.mon = "wlan0profiler"
    iface.requires_vif = True
    iface.driver = driver
    iface.phy = "phy0"
    iface.channel = 36
    iface.frequency = 5180
    return iface


@pytest.mark.parametrize(
    "driver, refused",
    [("ath12k_wifi7_pci", True), ("mt7921u", False), ("iwlwifi", False)],
)
def test_fakeap_unsupported_only_on_ath12k(monkeypatch, driver, refused):
    """ath12k drops monitor TX (#311); the check runs no staging command."""
    iface = _iface(driver)
    calls = _record_staging(monkeypatch, iface)
    monkeypatch.setattr(Interface, "get_driver", lambda self, name: driver)
    reason = iface.fakeap_unsupported()
    assert bool(reason) is refused
    if refused:
        assert "hostapd mode" in reason
        assert "wlan0" in reason
    assert calls == []


IW_PHY_BRCMFMAC = """\
\tAvailable Antennas: TX 0 RX 0
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * P2P-client
\t\t * P2P-GO
\t\t * P2P-device
\tBand 1:
\tSupported commands:
\t\t * new_interface
\t\t * set_interface
"""
IW_PHY_MT76X2U = """\
\tConfigured Antennas: TX 0x202 RX 0x202
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * AP/VLAN
\t\t * monitor
\t\t * mesh point
\t\t * P2P-client
\t\t * P2P-GO
\tBand 1:
"""


R4_PHYS = {
    "0": [("wlan1", "managed"), ("wlanpi0", "monitor")],
    "1": [("wlan0", "managed")],
}
R4_IW = {"phy0": IW_PHY_MT76X2U, "phy1": IW_PHY_BRCMFMAC}
R4_DRIVERS = {"wlan0": "brcmfmac", "wlan1": "mt76x2u", "wlanpi0": "mt76x2u"}


class TestParseInterfaceModes:
    def test_brcmfmac_has_no_monitor(self):
        modes = Interface.parse_interface_modes(IW_PHY_BRCMFMAC)
        assert "monitor" not in modes
        assert "P2P-device" in modes
        assert "new_interface" not in modes

    def test_mt76x2u_has_monitor(self):
        modes = Interface.parse_interface_modes(IW_PHY_MT76X2U)
        assert {"monitor", "mesh point", "AP/VLAN"} <= modes

    def test_iw_failure_is_empty(self):
        assert Interface.parse_interface_modes("command failed: No such device") == (
            set()
        )


def test_monitor_support_unknown_when_iw_fails(monkeypatch):
    def fail(cmd, *a, **k):
        raise subprocess.CalledProcessError(237, cmd)

    monkeypatch.setattr("profiler.interface.run_command", fail)
    assert Interface().get_monitor_support("9") is None


class TestMonitorUnsupported:
    @staticmethod
    def _iface(monkeypatch, name, phys, iw_info, drivers):
        from collections import namedtuple

        phy = namedtuple("phy", ["phy_id", "interfaces"])
        dev = namedtuple("iface", ["name", "ifindex", "addr", "type"])
        listing = [
            phy(pid, [dev(n, "", "", t) for n, t in ifaces])
            for pid, ifaces in phys.items()
        ]
        staged = []
        monkeypatch.setattr(
            "profiler.interface._run_staging_command", lambda cmd: staged.append(cmd)
        )
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: listing)
        )
        monkeypatch.setattr(
            "profiler.interface.run_command",
            lambda cmd, *a, **k: iw_info[cmd[2]] if cmd[:2] == ["iw", "phy"] else "",
        )
        monkeypatch.setattr(Interface, "get_driver", lambda self, n: drivers[n])
        iface = Interface()
        iface.name = name
        return iface, staged

    def test_r4_onboard_refused_with_usb_suggested(self, monkeypatch):
        iface, staged = self._iface(monkeypatch, "wlan0", R4_PHYS, R4_IW, R4_DRIVERS)
        reason = iface.monitor_unsupported()
        assert reason.startswith("wlan0 (brcmfmac) does not support monitor mode")
        assert "Monitor-capable: wlan1 (mt76x2u)." in reason
        assert "-i wlan1" in reason
        assert "wlanpi0" not in reason
        assert staged == []

    def test_usb_adapter_accepted(self, monkeypatch):
        iface, _ = self._iface(monkeypatch, "wlan1", R4_PHYS, R4_IW, R4_DRIVERS)
        assert iface.monitor_unsupported() == ""

    def test_no_alternative(self, monkeypatch):
        iface, _ = self._iface(
            monkeypatch,
            "wlan0",
            {"1": [("wlan0", "managed")]},
            {"phy1": IW_PHY_BRCMFMAC},
            {"wlan0": "brcmfmac"},
        )
        assert iface.monitor_unsupported().endswith(
            "No other wireless interface supports it."
        )

    @pytest.mark.parametrize("name, iw", [("wlan9", IW_PHY_BRCMFMAC), ("wlan0", "")])
    def test_unknown_fails_open(self, monkeypatch, name, iw):
        iface, _ = self._iface(
            monkeypatch,
            name,
            {"1": [("wlan0", "managed")]},
            {"phy1": iw},
            {"wlan0": "brcmfmac"},
        )
        assert iface.monitor_unsupported() == ""


def test_list_interfaces_shows_monitor_column(monkeypatch, capsys):
    from collections import namedtuple

    phy = namedtuple("phy", ["phy_id", "interfaces"])
    dev = namedtuple("iface", ["name", "ifindex", "addr", "type"])
    listing = [
        phy("0", [dev("wlan1", "", "", "managed")]),
        phy("1", [dev("wlan0", "", "", "managed")]),
    ]
    iw = {"phy0": IW_PHY_MT76X2U, "phy1": IW_PHY_BRCMFMAC}
    monkeypatch.setattr(Interface, "build_iw_phy_list", staticmethod(lambda: listing))
    monkeypatch.setattr(
        "profiler.interface.run_command",
        lambda cmd, *a, **k: iw[cmd[2]] if cmd[:2] == ["iw", "phy"] else "",
    )
    for name in ("get_ethtool_info", "get_driver", "get_chipset"):
        monkeypatch.setattr(Interface, name, lambda self, i: "")
    monkeypatch.setattr(Interface, "get_mode", lambda self, iface="": "managed")
    Interface().print_interface_information()
    rows = {
        line.split()[1]: line.split()
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("phy")
    }
    assert rows["wlan1"][2:4] == ["managed", "yes"]
    assert rows["wlan0"][2:4] == ["managed", "no"]


def _assert_no_iftype_change_while_up(calls, initially_up=("wlan0",)):
    """#283: `iw dev X set type ...` -EBUSYs on a running iface for every driver
    except iwlwifi. Staging must only change iftype while X is admin-down.

    The primary is assumed UP at entry (its usual state), so staging that
    drops the leading `ip link set X down` fails too."""
    up = set(initially_up)
    for cmd in calls:
        if cmd[:3] == ["ip", "link", "set"]:
            (up.add if cmd[4] == "up" else up.discard)(cmd[3])
        elif cmd[:2] == ["iw", "dev"] and "type" in cmd:
            assert cmd[2] not in up, f"iftype change while {cmd[2]} is up: {cmd}"


class TestStagingNeverChangesIftypeWhileUp:
    @pytest.mark.parametrize(
        "driver", ["ath12k_wifi7_pci", "mt7925u", "mt76x2u", "iwlwifi"]
    )
    def test_hostapd(self, monkeypatch, driver):
        iface = _iface(driver)
        calls = _record_staging(monkeypatch, iface)
        iface.stage_interface_hostapd()
        _assert_no_iftype_change_while_up(calls)
        assert not any("__ap" in c for c in calls)

    @pytest.mark.parametrize(
        "driver", ["ath12k_wifi7_pci", "mt76x2u", "iwlwifi", "88XXau"]
    )
    def test_listen_only(self, monkeypatch, driver):
        iface = _iface(driver)
        if "88XXau" in driver:
            iface.requires_vif = False
        calls = _record_staging(monkeypatch, iface)
        iface.stage_interface_listen_only()
        _assert_no_iftype_change_while_up(calls)

    @pytest.mark.parametrize("driver", ["mt76x2u", "iwlwifi", "88XXau"])
    def test_fakeap(self, monkeypatch, driver):
        iface = _iface(driver)
        calls = _record_staging(monkeypatch, iface)
        iface.stage_interface_fakeap()
        _assert_no_iftype_change_while_up(calls)


@pytest.mark.parametrize(
    "stage, driver",
    [
        ("stage_interface_fakeap", "iwlwifi"),
        ("stage_interface_fakeap", "88XXau"),
        ("stage_interface_fakeap", "mt76x2u"),
        ("stage_interface_listen_only", "88XXau"),
        ("stage_interface_listen_only", "mt76x2u"),
    ],
)
def test_monitor_tuned_by_frequency_not_channel_number(monkeypatch, stage, driver):
    iface = _iface(driver)
    if stage == "stage_interface_listen_only" and driver == "88XXau":
        iface.requires_vif = False
    iface.channel, iface.frequency = 1, 5955
    calls = _record_staging(monkeypatch, iface)
    getattr(iface, stage)()
    if stage == "stage_interface_fakeap":
        assert not any("freq" in c for c in calls), "fakeAP tunes after the check"
        iface.tune_monitor()
    tunes = [c[2:] for c in calls if c[0] == "iw" and c[2:3] == ["set"]]
    assert tunes
    assert all(t[:3] == ["set", "freq", "5955"] for t in tunes), tunes


def test_stage_hostapd_command_sequence(monkeypatch):
    """Golden sequence: LAR scan, then a monitor vif. Primary left UP+managed."""
    iface = _iface("ath12k_wifi7_pci")
    calls = _record_staging(monkeypatch, iface)
    iface.stage_interface_hostapd()
    assert calls == [
        ["ip", "link", "set", "wlan0", "down"],
        ["iw", "dev", "wlan0", "set", "type", "managed"],
        ["ip", "link", "set", "wlan0", "up"],
        ["iw", "wlan0", "scan"],
        ["iw", "phy", "phy0", "interface", "add", "wlan0profiler", "type", "monitor"],
        ["ip", "link", "set", "wlan0profiler", "up"],
    ]


class TestParseApCapabilities:
    def test_wifi7_phy(self):
        info = "\tHE Iftypes: managed\n\tHE Iftypes: AP\n\tEHT Iftypes: AP, P2P-GO\n"
        assert Interface.parse_ap_capabilities(info) == {"he": True, "eht": True}

    def test_wifi6e_phy_mt7921(self):
        info = "\tHE Iftypes: managed\n\tHE Iftypes: AP\n"
        assert Interface.parse_ap_capabilities(info) == {"he": True, "eht": False}

    def test_wifi5_phy_mt7612u(self):
        assert Interface.parse_ap_capabilities("\tBand 1:\n") == {
            "he": False,
            "eht": False,
        }

    def test_he_only_for_sta_does_not_count(self):
        info = "\tHE Iftypes: managed, P2P-client\n"
        assert Interface.parse_ap_capabilities(info) == {"he": False, "eht": False}


class TestStaleMonVif:
    def test_deleted_only_when_present(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            "profiler.interface.run_command", lambda cmd, *a, **k: calls.append(cmd)
        )
        iface = _iface("mt76x2u")
        monkeypatch.setattr("profiler.interface.os.path.isdir", lambda p: False)
        iface._remove_mon_vif()
        assert calls == []
        checked = []
        monkeypatch.setattr(
            "profiler.interface.os.path.isdir", lambda p: checked.append(p) or True
        )
        iface._remove_mon_vif()
        assert checked == ["/sys/class/net/wlan0profiler"]
        assert calls == [["iw", "dev", "wlan0profiler", "del"]]

    def test_88xxau_setup_state_still_cleans_stale_vif(self, monkeypatch):
        """Real setup() leaves mon="" / requires_vif=False for rtl88XXau; the
        stale <name>profiler from an earlier run must still be removed."""
        calls = []
        monkeypatch.setattr(
            "profiler.interface.run_command", lambda cmd, *a, **k: calls.append(cmd)
        )
        monkeypatch.setattr("profiler.interface.os.path.isdir", lambda p: True)
        iface = Interface()
        iface.name = "wlan0"
        iface.driver = "88XXau"
        iface._remove_mon_vif()
        assert calls == [["iw", "dev", "wlan0profiler", "del"]]

    @pytest.mark.parametrize("driver", ["iwlwifi", "88XXau"])
    def test_fakeap_removes_stale_vif_for_primary_as_monitor_drivers(
        self, monkeypatch, driver
    ):
        """A stale wlan0profiler from an earlier hostapd run must be deleted even
        when fakeAP will not use a vif (regression: requires_vif was cleared
        before the cleanup ran, so it silently skipped)."""
        iface = _iface(driver)
        if "88XXau" in driver:
            iface.mon, iface.requires_vif = "", False
        calls = _record_staging(monkeypatch, iface, real_remove_vif=True)
        iface.stage_interface_fakeap()
        assert ["iw", "dev", "wlan0profiler", "del"] in calls


def test_get_ap_capabilities_queries_selected_phy(monkeypatch):
    seen = []
    monkeypatch.setattr(
        "profiler.interface.run_command",
        lambda cmd, *a, **k: seen.append(cmd) or "\tHE Iftypes: AP\n",
    )
    iface = _iface("mt7921e")
    iface.phy = "phy7"
    assert iface.get_ap_capabilities() == {"he": True, "eht": False}
    assert seen == [["iw", "phy", "phy7", "info"]]


class TestCheckRegDomain:
    MIXED = (
        "global\ncountry 00: DFS-UNSET\n\nphy#1 (self-managed)\ncountry US: DFS-FCC\n"
    )

    @staticmethod
    def _run(monkeypatch, caplog, phy, output):
        import logging

        monkeypatch.setattr("profiler.interface.run_command", lambda *a, **k: output)
        iface = _iface("x")
        iface.phy = phy
        with caplog.at_level(logging.DEBUG, logger="interface"):
            iface.check_reg_domain()
        return caplog.text

    def test_selected_self_managed_phy(self, monkeypatch, caplog):
        text = self._run(monkeypatch, caplog, "phy1", self.MIXED)
        assert "is US (phy1)" in text
        assert "appears unset" not in text

    def test_other_phy_does_not_borrow(self, monkeypatch, caplog):
        text = self._run(monkeypatch, caplog, "phy0", self.MIXED)
        assert "appears unset" in text
        assert "wlanpi-reg-domain set" in text

    def test_global_applies_when_phy_unset(self, monkeypatch, caplog):
        out = "global\ncountry US: DFS-FCC\n\nphy#0 (self-managed)\ncountry 00: DFS-UNSET\n"
        text = self._run(monkeypatch, caplog, "phy0", out)
        assert "is US (global)" in text


class TestLeaveRadioAsFound:
    def _phys(self):
        from collections import namedtuple

        iface = namedtuple("iface", ["name", "ifindex", "addr", "type"])
        phy = namedtuple("phy", ["phy_id", "interfaces"])
        return [
            phy(
                "0",
                [
                    iface("wlan0", "3", "", "managed"),
                    iface("wlanpi0", "4", "", "monitor"),
                    iface("wlanpi9", "5", "", "monitor"),
                ],
            ),
            phy("1", [iface("wlanpi1", "6", "", "monitor")]),
        ]

    @pytest.mark.parametrize(
        "driver,paused", [("iwlwifi", ["wlanpi0"]), ("mt7925u", [])]
    )
    def test_lar_scan_pauses_same_radio_monitors_on_iwlwifi(
        self, monkeypatch, driver, paused
    ):
        iface = _iface(driver)
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr(
            "profiler.interface._admin_up",
            lambda i: i in ("wlan0", "wlanpi0", "wlanpi1"),
        )
        iface.stage_interface_hostapd()
        assert calls[: len(paused) + 1] == [
            *(["ip", "link", "set", m, "down"] for m in paused),
            ["ip", "link", "set", "wlan0", "down"],
        ]
        scan = calls.index(["iw", "wlan0", "scan"])
        assert calls[scan + 1 : scan + 1 + len(paused)] == [
            ["ip", "link", "set", m, "up"] for m in paused
        ]
        assert not any(c[3:] == ["wlanpi1", "down"] for c in calls if len(c) > 4)

    @pytest.mark.parametrize(
        "stage", ["stage_interface_fakeap", "stage_interface_listen_only"]
    )
    def test_other_staging_modes_pause_too(self, monkeypatch, stage):
        iface = _iface("iwlwifi")
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr("profiler.interface._admin_up", lambda i: i == "wlanpi0")
        getattr(iface, stage)()
        assert calls.index(["ip", "link", "set", "wlanpi0", "down"]) < calls.index(
            ["ip", "link", "set", "wlan0", "down"]
        )
        assert calls.index(["iw", "wlan0", "scan"]) < calls.index(
            ["ip", "link", "set", "wlanpi0", "up"]
        )

    def test_monitor_restored_when_staging_fails(self, monkeypatch):
        from profiler.interface import InterfaceError

        iface = _iface("iwlwifi")
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr("profiler.interface._admin_up", lambda i: i == "wlanpi0")

        def fail_on_primary_up(cmd):
            calls.append(cmd)
            if cmd == ["ip", "link", "set", "wlan0", "up"]:
                raise InterfaceError("boom")
            return ""

        monkeypatch.setattr(
            "profiler.interface._run_staging_command", fail_on_primary_up
        )
        with pytest.raises(InterfaceError):
            iface.stage_interface_hostapd()
        assert calls[-1] == ["ip", "link", "set", "wlanpi0", "up"]

    def test_failed_monitor_down_aborts_before_the_scan(self, monkeypatch):
        from profiler.interface import InterfaceError

        iface = _iface("iwlwifi")
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr("profiler.interface._admin_up", lambda i: i == "wlanpi0")

        def fail_down(cmd):
            calls.append(cmd)
            raise InterfaceError("busy")

        monkeypatch.setattr("profiler.interface._run_staging_command", fail_down)
        with pytest.raises(InterfaceError):
            iface.stage_interface_hostapd()
        assert calls == [["ip", "link", "set", "wlanpi0", "down"]]

    def test_admin_up_reads_iff_up_and_raises_when_unreadable(
        self, tmp_path, monkeypatch
    ):
        from profiler import interface
        from profiler.interface import InterfaceError

        real_open = open

        def fake_open(path, *a, **k):
            return real_open(tmp_path / path.split("/")[-2], *a, **k)

        (tmp_path / "up").write_text("0x1003\n")
        (tmp_path / "down").write_text("0x1002\n")
        monkeypatch.setattr("builtins.open", fake_open)
        assert interface._admin_up("up") is True
        assert interface._admin_up("down") is False
        with pytest.raises(InterfaceError):
            interface._admin_up("gone")

    IW_DEV_WLANPI0 = """\
Interface wlanpi0
	ifindex 5
	wdev 0x2
	addr 48:e1:5c:a3:77:2d
	type monitor
	channel 1 (2412 MHz), width: 20 MHz (no HT), center1: 2412 MHz
"""

    @pytest.mark.parametrize(
        "info, args",
        [
            (IW_DEV_WLANPI0, ["2412", "NOHT"]),
            ("channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz", ["2412", "20"]),
            (
                "channel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz",
                ["5180", "80", "5210"],
            ),
            (
                "channel 37 (6135 MHz), width: 160 MHz, center1: 6185 MHz",
                ["6135", "160", "6185"],
            ),
            ("Interface wlanpi0\n\ttype monitor\n", []),
        ],
    )
    def test_monitor_chandef(self, info, args):
        assert Interface.monitor_chandef(info) == args

    @pytest.mark.parametrize(
        "stage, driver",
        [
            ("stage_interface_fakeap", "mt7925e"),
            ("stage_interface_fakeap", "mt7925u"),
            ("stage_interface_listen_only", "mt7925e"),
        ],
    )
    def test_sibling_monitor_channel_saved_and_restored(
        self, monkeypatch, stage, driver
    ):
        """#312: mt7925 keeps one monitor channel per radio, so tuning our
        monitor moves wlanpiN too. The kernel reports and accepts that channel
        only while the primary is down."""
        iface = _iface(driver)
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr(
            "profiler.interface._admin_up",
            lambda i: i in ("wlan0", "wlanpi0", "wlanpi1"),
        )

        def run(cmd, *a, **k):
            calls.append(cmd)
            if cmd == ["iw", "dev", "wlanpi0", "info"]:
                return self.IW_DEV_WLANPI0
            return "wpa_cli v2.10\n"

        monkeypatch.setattr("profiler.interface.run_command", run)
        getattr(iface, stage)()
        read = calls.index(["iw", "dev", "wlanpi0", "info"])
        assert calls.index(["ip", "link", "set", "wlan0", "down"]) < read
        assert read < calls.index(["ip", "link", "set", "wlan0", "up"])
        assert not any(c[:3] == ["iw", "dev", "wlanpi9"] for c in calls)
        assert not any(c[:3] == ["iw", "dev", "wlanpi1"] for c in calls)

        calls.clear()
        iface.primary_was_up = True
        iface.reset_interface()
        restore = calls.index(["iw", "dev", "wlanpi0", "set", "freq", "2412", "NOHT"])
        assert calls.index(["iw", "dev", "wlan0", "set", "type", "managed"]) < restore
        assert restore < calls.index(["ip", "link", "set", "wlan0", "up"])

    @pytest.mark.parametrize("driver", ["iwlwifi", "mt7921u", "ath12k_wifi7_pci"])
    @pytest.mark.parametrize(
        "stage", ["stage_interface_fakeap", "stage_interface_listen_only"]
    )
    def test_other_drivers_stage_as_before(self, monkeypatch, stage, driver):
        """Only mt7925 is checked on hardware (#378); others keep main's order."""
        iface = _iface(driver)
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr("profiler.interface._admin_up", lambda i: True)
        getattr(iface, stage)()
        assert iface.monitor_channels == []
        assert not any(c[:3] == ["iw", "dev", "wlanpi0"] for c in calls)

    def test_hostapd_does_not_touch_sibling_monitor_channel(self, monkeypatch):
        iface = _iface("mt7925u")
        calls = _record_staging(monkeypatch, iface)
        monkeypatch.setattr(
            Interface, "build_iw_phy_list", staticmethod(lambda: self._phys())
        )
        monkeypatch.setattr("profiler.interface._admin_up", lambda i: True)
        iface.stage_interface_hostapd()
        iface.reset_interface()
        assert not any(c[:3] == ["iw", "dev", "wlanpi0"] for c in calls)

    @pytest.mark.parametrize("was_up", [True, False])
    def test_reset_restores_primary_admin_state(self, monkeypatch, was_up):
        calls = []
        monkeypatch.setattr(
            "profiler.interface.run_command", lambda cmd, *a, **k: calls.append(cmd)
        )
        iface = _iface("mt7925u")
        iface.primary_was_up = was_up
        iface.reset_interface()
        assert calls[-1] == (
            ["ip", "link", "set", "wlan0", "up"]
            if was_up
            else ["iw", "dev", "wlan0", "set", "type", "managed"]
        )
