import queue

import pytest
from scapy.all import Dot11, rdpcap

from profiler import profiler


class TestProfiler:
    @staticmethod
    def get_dot11_elt_dict(frame, p):
        ie_buffer = bytes(frame.payload)

        ie_buffer = ie_buffer[24:]

        ie_buffer = ie_buffer[4:]

        ie_buffer = ie_buffer[:-4]

        dot11_elt_dict = p.process_information_elements(ie_buffer)
        return dot11_elt_dict

    @pytest.mark.parametrize(
        "expected,pcap", [("non_utf-8_ssid", "./tests/pcaps/0xc6.pcapng")]
    )
    def test_non_utf8_decode(self, expected, pcap):
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False
        cap = rdpcap(pcap)
        is_6ghz = False
        ssid, oui, chipset, capabilities = p.analyze_assoc_req(cap[0], is_6ghz)
        assert ssid is not None
        assert oui is not None
        assert chipset == ""
        assert capabilities is not None

    @pytest.mark.parametrize(
        "expected,pcap",
        [
            (
                "apple",
                "./tests/pcaps/Apple_MXCU2LLA_PrivateMAC_76-32-e8-00-00-00_5.8GHz-anonymized.pcap",
            ),
            (
                "apple",
                "./tests/pcaps/Apple_MXCU2LLA_RealMAC_04-72-95-00-00-00_5.8GHz-anonymized.pcap",
            ),
            (
                "samsung",
                "./tests/pcaps/SM-G977U_Android10_PhoneMAC_d4-53-83-00-00-00_5.8GHz-anonymized.pcap",
            ),
            (
                "samsung",
                "./tests/pcaps/SM-G977U_Android10_RandomizedMAC_26-a0-e2-00-00-00_5.8GHz-anonymized.pcap",
            ),
        ],
    )
    def test_resolve_oui_manuf(self, expected, pcap):
        p = profiler.Profiler()

        cap = rdpcap(pcap)
        dot11_elt_dict = self.get_dot11_elt_dict(cap[0], p)
        assert dot11_elt_dict is not None
        manuf = p.resolve_oui_manuf(cap[0].addr2, dot11_elt_dict)
        assert expected in manuf.lower()

    def test_6e_pcap(self):
        pcap = "./tests/pcaps/IntelAX210_Windows10_10-3d-1c-00-00-00_6.0GHz-anonymized.pcap"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False
        cap = rdpcap(pcap)

        ssid, oui_manuf, chipset, capabilities = p.analyze_assoc_req(
            cap[0], is_6ghz=True
        )
        assert ssid == "WLANPI_1"
        assert oui_manuf == "Intel"
        assert chipset == "Intel"
        for capability in capabilities:
            if capability.name == "802.11n":
                assert "Not reported" in capability.value
            if capability.name == "802.11ac":
                assert "Not reported" in capability.value
            if capability.name == "802.11ax":
                assert True
            if capability.name == "6 GHz Operating Class":
                assert "Supported" in capability.value
            if capability.name == "6 GHz Capability":
                assert "Supported" in capability.value

    def test_5ghz_pcap(self):
        pcap = "./tests/pcaps/SM-G977U_Android10_RandomizedMAC_26-a0-e2-00-00-00_5.8GHz-anonymized.pcap"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False
        cap = rdpcap(pcap)

        ssid, oui_manuf, chipset, capabilities = p.analyze_assoc_req(
            cap[0], is_6ghz=True
        )
        assert ssid == "WLANPI_1"
        assert "Samsung" in oui_manuf
        assert chipset == "Broadcom"

        found_11n = False
        found_11n_nss = False
        found_11ac = False
        found_11ac_nss = False
        found_11ax = False

        for capability in capabilities:
            if capability.name == "802.11n":
                assert capability.value == "Supported"
                found_11n = True
            if capability.name == "802.11n/HT NSS":
                assert capability.value == "2"
                found_11n_nss = True
            if capability.name == "802.11ac":
                assert capability.value == "Supported"
                assert capability.db_value == 1
                found_11ac = True
            if capability.name == "802.11ac/VHT NSS":
                assert capability.value == "2"
                found_11ac_nss = True
            if capability.name == "802.11ax":
                found_11ax = True

        assert found_11n, "802.11n capability not found"
        assert found_11n_nss, "802.11n NSS capability not found"
        assert found_11ac, "802.11ac capability not found"
        assert found_11ac_nss, "802.11ac NSS capability not found"
        assert found_11ax, "802.11ax capability not found"


class TestGCMP256CipherRegression:
    """
    Regression tests to ensure GCMP-256 cipher detection stays correct.

    These tests prevent accidentally reverting to the old 'gcmp256' boolean format.
    GCMP-256 should now be reported in cipher capabilities (group_cipher/pairwise_cipher).
    """

    def test_gcmp256_no_standalone_capability(self):
        """Ensure old standalone 'gcmp256' capability doesn't exist anymore"""
        pcap = "./tests/pcaps/wifi7/OnePlus11_Android15.pcapng"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False

        cap = rdpcap(pcap)
        _, _, _, capabilities = p.analyze_assoc_req(cap[0], is_6ghz=False)

        for capability in capabilities:
            assert capability.db_key != "gcmp256", (
                "Found old 'gcmp256' capability - should be in cipher capabilities now"
            )

    def test_gcmp256_in_cipher_capabilities(self):
        """Ensure GCMP-256 is detected in cipher capabilities"""
        pcap = "./tests/pcaps/wifi7/OnePlus11_Android15.pcapng"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False

        cap = rdpcap(pcap)
        _, _, _, capabilities = p.analyze_assoc_req(cap[0], is_6ghz=False)

        group_cipher = None
        pairwise_cipher = None

        for capability in capabilities:
            if capability.db_key == "group_cipher":
                group_cipher = capability
            elif capability.db_key == "pairwise_cipher":
                pairwise_cipher = capability

        assert group_cipher is not None or pairwise_cipher is not None, (
            "No cipher capabilities found"
        )

        has_gcmp256 = False
        if group_cipher and "GCMP-256" in str(group_cipher.value):
            has_gcmp256 = True
        if pairwise_cipher and "GCMP-256" in str(pairwise_cipher.value):
            has_gcmp256 = True

        assert has_gcmp256, "GCMP-256 not found in group_cipher or pairwise_cipher"

    def test_gcmp256_cipher_value_format(self):
        """Ensure cipher capabilities use 'CIPHER-NAME (TYPE)' format"""
        pcap = "./tests/pcaps/wifi7/OnePlus11_Android15.pcapng"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False

        cap = rdpcap(pcap)
        _, _, _, capabilities = p.analyze_assoc_req(cap[0], is_6ghz=False)

        for capability in capabilities:
            if capability.db_key in ("group_cipher", "pairwise_cipher"):
                value = str(capability.value)

                if "GCMP-256" in value:
                    assert "(9)" in value, (
                        f"GCMP-256 cipher should include type (9), got: {value}"
                    )

                if "GCMP-256" in value:
                    assert capability.db_value == 9, (
                        f"GCMP-256 db_value should be 9, got: {capability.db_value}"
                    )

    def test_gcmp256_pairwise_multiple_ciphers(self):
        """Test that multiple pairwise ciphers are comma-separated"""
        pcap = "./tests/pcaps/wifi7/Pixel8_Android16.pcapng"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False

        cap = rdpcap(pcap)
        _, _, _, capabilities = p.analyze_assoc_req(cap[0], is_6ghz=False)

        pairwise_cipher = None
        for capability in capabilities:
            if capability.db_key == "pairwise_cipher":
                pairwise_cipher = capability
                break

        if pairwise_cipher and "," in str(pairwise_cipher.value):
            value = str(pairwise_cipher.value)
            assert "(" in value
            assert ")" in value, (
                f"Cipher format should include types in parentheses: {value}"
            )

    def test_cipher_capabilities_always_present(self):
        """Ensure group_cipher and pairwise_cipher capabilities always exist"""
        pcap = "./tests/pcaps/SM-G977U_Android10_RandomizedMAC_26-a0-e2-00-00-00_5.8GHz-anonymized.pcap"
        p = profiler.Profiler()
        p.ft_disabled = False
        p.he_disabled = False
        p.be_disabled = False

        cap = rdpcap(pcap)
        _, _, _, capabilities = p.analyze_assoc_req(cap[0], is_6ghz=False)

        has_group_cipher = False
        has_pairwise_cipher = False

        for capability in capabilities:
            if capability.db_key == "group_cipher":
                has_group_cipher = True
            elif capability.db_key == "pairwise_cipher":
                has_pairwise_cipher = True

        assert has_group_cipher, "group_cipher capability not found"
        assert has_pairwise_cipher, "pairwise_cipher capability not found"

    def test_cipher_not_reported_when_no_rsn(self):
        """Test cipher capabilities when RSN IE is not present"""
        pass


class TestPhase0Parsing:
    """Parsing correctness fixes (phase 0)."""

    def test_operating_classes_pops_current_class(self):
        caps = profiler.Profiler.analyze_operating_classes(
            {59: [131, 81, 115, 118, 121]}
        )
        cap = next(c for c in caps if c.db_key == "six_ghz_operating_class_supported")
        assert cap.db_value == 0

    def test_operating_classes_detects_6ghz_alternative(self):
        caps = profiler.Profiler.analyze_operating_classes({59: [81, 131, 132]})
        cap = next(c for c in caps if c.db_key == "six_ghz_operating_class_supported")
        assert cap.db_value == 1

    def test_power_capability_sign_extends_max(self):
        caps = profiler.Profiler.analyze_power_capability_ie({33: [10, 0xF8]})
        max_cap = next(c for c in caps if c.db_key == "max_power")
        min_cap = next(c for c in caps if c.db_key == "min_power")
        assert max_cap.db_value == -8
        assert min_cap.db_value == 10


class TestPcapSquelch:
    """Squelch in --pcap mode keys on client MAC and band using capture time."""

    PCAP = "./tests/pcaps/Urovo_rt40s.pcap"

    @staticmethod
    def run_pcap(frames, tmp_path, monkeypatch):
        monkeypatch.setattr(profiler, "update_last_profile_record", lambda mac: None)
        (tmp_path / "reports").mkdir()
        frame_queue = queue.Queue()
        for frame in frames:
            frame_queue.put(frame)
        config = {
            "GENERAL": {
                "channel": 1,
                "listen_only": False,
                "files_path": [str(tmp_path)],
                "pcap_analysis": TestPcapSquelch.PCAP,
                "ft_disabled": False,
                "he_disabled": False,
                "be_disabled": False,
            }
        }
        with pytest.raises(SystemExit) as exit_info:
            profiler.Profiler(config, frame_queue)
        assert exit_info.value.code == 0
        client_dir = tmp_path / "clients" / "b4-29-3d-8a-04-76"
        return sorted(p.name for p in client_dir.glob("*.txt"))

    def test_requests_seconds_apart_in_capture_are_all_profiled(
        self, tmp_path, monkeypatch
    ):
        frames = rdpcap(self.PCAP)
        assert frames[1].time - frames[0].time > 3

        reports = self.run_pcap(frames, tmp_path, monkeypatch)

        assert reports == [
            "b4-29-3d-8a-04-76_2.4GHz.txt",
            "b4-29-3d-8a-04-76_5GHz.txt",
        ]

    def test_different_band_request_within_squelch_window_is_profiled(
        self, tmp_path, monkeypatch
    ):
        frames = rdpcap(self.PCAP)
        frames[1].time = frames[0].time + 1

        reports = self.run_pcap(frames, tmp_path, monkeypatch)

        assert reports == [
            "b4-29-3d-8a-04-76_2.4GHz.txt",
            "b4-29-3d-8a-04-76_5GHz.txt",
        ]

    def test_same_band_request_within_squelch_window_is_dropped(
        self, tmp_path, monkeypatch
    ):
        frames = rdpcap(self.PCAP)
        first = frames[0]
        within_window = first.copy()
        within_window.time = first.time + 1
        after_window = first.copy()
        after_window.time = first.time + 3

        profiled = []
        orig_profile = profiler.Profiler.profile

        def record_profile(inst, frame):
            profiled.append(frame)
            return orig_profile(inst, frame)

        monkeypatch.setattr(profiler.Profiler, "profile", record_profile)

        self.run_pcap([first, within_window, after_window], tmp_path, monkeypatch)

        assert len(profiled) == 2
        assert profiled[0].time == first.time
        assert profiled[1].time == after_window.time

    def test_frame_without_radiotap_frequency_squelches_cleanly(
        self, tmp_path, monkeypatch
    ):
        first = Dot11(addr2="b4:29:3d:8a:04:76")
        first.time = 100.0
        second = Dot11(addr2="b4:29:3d:8a:04:76")
        second.time = 101.0

        profiled = []
        monkeypatch.setattr(
            profiler.Profiler, "profile", lambda _self, frame: profiled.append(frame)
        )

        self.run_pcap([first, second], tmp_path, monkeypatch)

        assert len(profiled) == 1
