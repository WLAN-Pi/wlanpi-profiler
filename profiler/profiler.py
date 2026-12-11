# profiler : a Wi-Fi client capability analyzer tool
# Copyright : (c) 2024 Josh Schmelzle
# License : BSD-3-Clause
# Maintainer : josh@joshschmelzle.com

"""
profiler.profiler
~~~~~~~~~~~~~~~~~

profiler code goes here, separate from fake ap code.
"""

import csv
import inspect
import json
import logging
import os
import signal
import sys
import time
import traceback
import warnings
from queue import Empty
from typing import Any

# Suppress cryptography deprecation warnings before importing scapy
# (TripleDES moving to cryptography.hazmat.decrepit)
try:
    from cryptography.utils import CryptographyDeprecationWarning

    warnings.filterwarnings(
        "ignore",
        message="TripleDES has been moved",
        category=CryptographyDeprecationWarning,
    )
except ImportError:
    pass

try:
    from manuf2 import manuf
except ModuleNotFoundError:
    manuf = None

from scapy.all import Dot11, Dot11FCS, RadioTap, wrpcap

from .__version__ import __version__
from .constants import (
    _20MHZ_FREQUENCY_CHANNEL_MAP,
    EHT_CAPABILITIES_IE_EXT_TAG,
    EXT_CAPABILITIES_IE_TAG,
    FT_CAPABILITIES_IE_TAG,
    HE_6_GHZ_BAND_CAP_IE_EXT_TAG,
    HE_CAPABILITIES_IE_EXT_TAG,
    HE_SPATIAL_REUSE_IE_EXT_TAG,
    HT_CAPABILITIES_IE_TAG,
    IE_EXT_TAG,
    MLE_EXT_TAG,
    POWER_MIN_MAX_IE_TAG,
    RM_CAPABILITIES_IE_TAG,
    RSN_CAPABILITIES_IE_TAG,
    RSNX_TAG,
    SSID_PARAMETER_SET_IE_TAG,
    SUPPORTED_CHANNELS_IE_TAG,
    SUPPORTED_OPERATING_CLASSES_IE_TAG,
    VENDOR_SPECIFIC_IE_TAG,
    VHT_CAPABILITIES_IE_TAG,
)
from .helpers import (
    Base64Encoder,
    Capability,
    flag_last_object,
    get_bit,
    is_randomized,
    is_valid_mac,
    is_valid_ssid,
    set_directory_permissions,
    set_file_permissions,
    update_last_profile_record,
)


class Profiler:
    """Code handling analysis of client capablities"""

    def _setup_subprocess_logging(self, config: dict[str, Any] | None) -> None:
        """Configure logging for profiler subprocess.

        When running as a multiprocessing.Process, the logging configuration from
        the parent process is not inherited. This method sets up logging so that
        INFO and above messages are printed to stdout.
        """
        debug = False
        if config:
            debug = config.get("GENERAL", {}).get("debug", False)

        logging_level = logging.DEBUG if debug else logging.INFO

        logging.basicConfig(
            level=logging_level,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            stream=sys.stdout,
            force=True,
        )

    def __init__(
        self, config: dict[str, Any] | None = None, queue: Any | None = None
    ) -> None:
        try:
            self._setup_subprocess_logging(config)

            self.log = logging.getLogger(inspect.stack()[0][1].split("/")[-1])
            self.parent_pid = os.getppid()
            self.log.debug(
                "profiler pid: %s; parent pid: %s", os.getpid(), self.parent_pid
            )
            self.analyzed_hash: dict[int, Any] = {}
            self.config = config
            if config:
                self.log.debug("profiler __init__: processing config")
                channel = (config.get("GENERAL") or {}).get("channel")
                if channel:
                    self.channel = int(channel)
                else:
                    self.log.warning("profiler cannot determine channel from config")
                self.listen_only: bool = bool(
                    (config.get("GENERAL") or {}).get("listen_only")
                )
                _files_path = (config.get("GENERAL") or {}).get("files_path")
                self.files_path: list[Any] = (
                    _files_path if isinstance(_files_path, list) else [_files_path]
                )
                self.pcap_analysis = (config.get("GENERAL") or {}).get("pcap_analysis")
                self.ft_disabled: bool = bool(
                    (config.get("GENERAL") or {}).get("ft_disabled")
                )
                self.he_disabled: bool = bool(
                    (config.get("GENERAL") or {}).get("he_disabled")
                )
                self.be_disabled: bool = bool(
                    (config.get("GENERAL") or {}).get("be_disabled")
                )
                self.log.debug(
                    "profiler __init__: ft_disabled=%s, he_disabled=%s, be_disabled=%s",
                    self.ft_disabled,
                    self.he_disabled,
                    self.be_disabled,
                )
                self.reports_dir = os.path.join(str(self.files_path[0]), "reports")
                self.clients_dir = os.path.join(str(self.files_path[0]), "clients")
                self.csv_file = os.path.join(
                    self.reports_dir, f"profiler-{time.strftime('%Y-%m-%d')}.csv"
                )
            self.client_profiled_count = 0
            try:
                self.lookup = manuf.MacParser(update=False) if manuf else None
            except Exception as manuf_error:
                self.log.warning(
                    "Failed to initialize manuf.MacParser: %s. OUI lookups will be disabled.",
                    manuf_error,
                )
                self.lookup = None
            self.last_manuf = "N/A"
            self.running = True
            self.run(queue)
        except Exception as e:
            error_msg = f"FATAL ERROR in profiler __init__: {type(e).__name__}: {e}"
            self.log.error(error_msg, exc_info=True)

            sys.stderr.write(f"\n{error_msg}\n")
            traceback.print_exc(file=sys.stderr)
            sys.stderr.flush()
            raise

    def run(self, queue: Any) -> None:
        """Runner which performs checks prior to profiling an association request"""

        try:
            self.log.debug("profiler run(): starting")

            def shutdown_handler(signum: int, _frame: Any) -> None:
                self.log.info(f"Received signal {signum}, shutting down gracefully")
                self.running = False

            signal.signal(signal.SIGTERM, shutdown_handler)
            signal.signal(signal.SIGINT, shutdown_handler)

            self.log.debug("profiler run(): signal handlers registered")

            if queue:
                buffer: dict[Any, Any] = {}
                buffer_squelch = 3

                while self.running:
                    try:
                        frame = queue.get(timeout=1)
                    except Empty:
                        if self.pcap_analysis:
                            self.log.info(
                                "finished analyzing %s",
                                self.pcap_analysis,
                            )
                            sys.exit(0)
                        continue

                    if frame and isinstance(frame, (RadioTap, Dot11)):
                        if not is_valid_mac(frame.addr2):
                            continue

                        # A pcap is replayed in well under a second, so wall-clock
                        # time would squelch every later request from the same
                        # client; compare capture timestamps instead.
                        now = float(frame.time) if self.pcap_analysis else time.time()
                        if frame.addr2 in buffer:
                            toc = now - buffer[frame.addr2]
                            if toc < buffer_squelch:
                                self.log.debug(
                                    "already seen %s %s seconds ago; not sending to profiler process",
                                    frame.addr2,
                                    f"{toc:.2f}",
                                )
                                continue
                            else:
                                buffer[frame.addr2] = now
                        else:
                            buffer[frame.addr2] = now

                        self.profile(frame)

            self.log.info("Profiler subprocess shutting down cleanly")
        except Exception as error:
            msg = f"FATAL ERROR in profiler run(): {type(error).__name__}: {error}"
            self.log.error(msg, exc_info=True)

            sys.stderr.write(f"\n{msg}\n")
            traceback.print_exc(file=sys.stderr)
            sys.stderr.flush()
            raise

    def profile(self, frame: Any) -> None:
        """Handle profiling clients as they come into the queue"""
        freq = frame.ChannelFrequency
        self.log.debug("detected freq from assoc is %s", freq)

        update_last_profile_record(frame.addr2.replace(":", ""))

        channel = _20MHZ_FREQUENCY_CHANNEL_MAP.get(freq, 0)
        """
        All radio tap headers are malformed from some adapters on certain kernels.
        This has been observed in 5.15rc2 up to 5.15.1 with MediaTek adapters for example.
        If that is the case, we are unable to detect the frequency/channel from the association.
        ---------------------------------------------
        - Client MAC: 6e:1d:8a:28:32:51
        - OUI manufacturer lookup: Apple (Randomized MAC)
        - Chipset lookup: Broadcom
        - Frequency band: Unknown
        - Capture channel: 0
        ---------------------------------------------
        """
        if channel == 0:
            self.log.warning(
                "COULD NOT MAP FREQUENCY FROM RADIO TAP HEADER FOUND IN ASSOCIATION FRAME"
            )
        else:
            self.log.debug("detected freq from assoc maps to channel %s", channel)

        is_6ghz = False
        if freq:
            if freq > 2411 and freq < 2485:
                band = "2.4GHz"
            elif freq > 5100 and freq < 5900:
                band = "5GHz"
            elif freq > 5900 and freq < 7120:
                band = "6GHz"
                is_6ghz = True
            else:
                band = "unknown"
        else:
            band = "unknown"

        ssid, oui_manuf, chipset, capabilities = self.analyze_assoc_req(frame, is_6ghz)

        if not is_valid_ssid(ssid):
            self.log.debug(
                "Skipping frame from %s with invalid/corrupted SSID", frame.addr2
            )
            return

        analysis_hash = hash(f"{frame.addr2}: {capabilities}")
        if analysis_hash in self.analyzed_hash:
            self.log.info(
                "already seen %s (capabilities hash=%s) this session, ignoring...",
                frame.addr2,
                analysis_hash,
            )
        else:
            randomized = is_randomized(frame.addr2)
            text_report_oui_manuf = oui_manuf
            if randomized:
                if oui_manuf is None:
                    text_report_oui_manuf = "Randomized MAC"
                else:
                    text_report_oui_manuf = f"{oui_manuf} (Randomized MAC)"

            self.last_manuf = oui_manuf
            self.analyzed_hash[analysis_hash] = frame

            if self.listen_only:
                self.log.info(
                    "discovered association request for %s to %s",
                    frame.addr2,
                    ssid,
                )

            text_report = self.generate_text_report(
                text_report_oui_manuf,
                chipset,
                capabilities,
                frame.addr2,
                channel,
                band,
                ssid,
                self.listen_only,
            )

            self.log.info("generating text report for %s\n%s", frame.addr2, text_report)

            self.log.debug(
                "writing textual reports for %s (capabilities hash=%s) to %s",
                frame.addr2,
                analysis_hash,
                os.path.join(self.clients_dir, frame.addr2.replace(":", "-")),
            )
            self.write_analysis_to_file_system(
                text_report,
                capabilities,
                frame,
                oui_manuf,
                chipset,
                randomized,
                band,
                channel,
                self.listen_only,
            )

            self.client_profiled_count += 1

            self.log.debug(
                "%s clients profiled this session", self.client_profiled_count
            )

    @staticmethod
    def generate_text_report(
        oui_manuf: str,
        chipset: str,
        capabilities: list[Capability],
        client_mac: str,
        channel: int,
        band: str,
        ssid: str,
        listen_only: bool,
    ) -> str:
        """Generate a report for output"""
        text_report = "-" * 45
        if listen_only:
            text_report += f"\n - SSID: {ssid}"
        text_report += f"\n - Client MAC: {client_mac}"
        text_report += f"\n - OUI manufacturer lookup: {oui_manuf or 'Unknown'}"
        text_report += f"\n - Chipset lookup: {chipset or 'Unknown'}"
        band_label = ""
        if band[0] == "2":
            band_label = "2.4 GHz"
        elif band[0] == "5":
            band_label = "5 GHz"
        elif band[0] == "6":
            band_label = "6 GHz"
        else:
            band_label = "Unknown"
        text_report += f"\n - Frequency band: {band_label}"
        text_report += f"\n - Capture channel: {channel}\n"
        text_report += "-" * 45
        text_report += "\n"

        for capability in capabilities:
            if capability.name and capability.value:
                out = f"{capability.name:<40} {capability.value}"
                if out.strip():
                    text_report += out + "\n"

        text_report += "\n* Reported client capabilities are dependent on available features at the time of client association."
        text_report += "\n** Reported channels do not factor local regulatory domain. Detected channel sets are assumed contiguous."
        return text_report

    def write_analysis_to_file_system(
        self,
        text_report: str,
        capabilities: list[Capability],
        frame: Any,
        oui_manuf: str,
        chipset: str,
        randomized: bool,
        band: Any,
        channel: Any,
        listen_only: bool,
    ) -> None:
        """Write report files out to directories on the WLAN Pi (supports multi-path)"""
        log = logging.getLogger(inspect.stack()[0][3])
        client_mac = frame.addr2.replace(":", "-", 5)

        for _path_idx, files_path in enumerate(self.files_path):
            files_path_str = str(files_path)
            clients_dir = os.path.join(files_path_str, "clients")
            reports_dir = os.path.join(files_path_str, "reports")
            csv_file = os.path.join(
                reports_dir, f"profiler-{time.strftime('%Y-%m-%d')}.csv"
            )
            dest = os.path.join(clients_dir, client_mac)

            if not os.path.isdir(dest):
                try:
                    os.makedirs(dest, exist_ok=True)
                    set_directory_permissions(dest)
                except OSError:
                    log.exception("problem creating %s directory", dest)
                    continue

            data = {}

            data["mac"] = client_mac
            data["is_laa"] = randomized
            data["manuf"] = oui_manuf
            data["chipset"] = chipset

            if hasattr(frame, "info") and frame.info:
                try:
                    data["capture_ssid"] = frame.info.decode("utf-8", errors="ignore")
                except (AttributeError, UnicodeDecodeError):
                    data["capture_ssid"] = (
                        self.config.get("GENERAL", {}).get("ssid", "")
                        if self.config
                        else ""
                    )
            elif listen_only:
                data["capture_ssid"] = ""
            else:
                data["capture_ssid"] = (
                    self.config.get("GENERAL", {}).get("ssid", "")
                    if self.config
                    else ""
                )

            if hasattr(frame, "addr1"):
                data["capture_bssid"] = frame.addr1
            else:
                data["capture_bssid"] = ""

            if data.get("capture_bssid"):
                try:
                    data["capture_manuf"] = (
                        self.lookup.get_manuf(data["capture_bssid"])
                        if self.lookup
                        else "Unknown"
                    ) or "Unknown"
                except Exception:
                    data["capture_manuf"] = "Unknown"
            else:
                data["capture_manuf"] = "Unknown"

            data["capture_band"] = str(band[0]) if band != "unknown" else "0"
            data["capture_channel"] = channel

            features = {}
            for capability in capabilities:
                if capability.db_key:
                    features[capability.db_key] = capability.db_value
            data["features"] = features
            data["pcapng"] = json.dumps(bytes(frame), cls=Base64Encoder)
            data["schema_version"] = 2
            data["profiler_version"] = __version__

            if self.pcap_analysis:
                data["capture_source"] = "external"
            else:
                data["capture_source"] = "profiler"

            band_suffix = ""
            if band == "unknown":
                band_suffix = ""
            else:
                band_suffix = f"_{band}"

            text_filename = os.path.join(dest, f"{client_mac}{band_suffix}.txt")

            json_filename = os.path.join(dest, f"{client_mac}{band_suffix}.json")

            try:
                log.debug("writing json report to %s", json_filename)
                with open(json_filename, "w") as write_json_file:
                    json.dump(data, write_json_file)
                set_file_permissions(json_filename)

                log.debug("writing text report to %s", text_filename)
                with open(text_filename, "w") as file_writer:
                    file_writer.write(text_report)
                set_file_permissions(text_filename)

            except OSError:
                log.exception(
                    "error creating flat files to dump client info (%s)", text_filename
                )
                continue

            out_row = {"Client_Mac": client_mac, "OUI_Manuf": oui_manuf}

            out_fieldnames = ["Client_Mac", "OUI_Manuf"]

            for capability in capabilities:
                if capability.db_key:
                    features[capability.db_key] = capability.db_value

            for capability in capabilities:
                if capability.db_key is not None and capability.db_value is not None:
                    out_fieldnames.append(capability.db_key)
                    out_row[capability.db_key] = capability.db_value

            pcap_filename = os.path.splitext(text_filename)[0] + ".pcap"
            log.debug("writing to %s", pcap_filename)
            try:
                wrpcap(pcap_filename, [frame])
                set_file_permissions(pcap_filename)
            except OSError:
                log.exception(
                    "error creating pcap file to dump client frame (%s)", pcap_filename
                )
                continue

            if not os.path.exists(csv_file):
                with open(csv_file, mode="w") as file_obj:
                    csv_writer = csv.DictWriter(file_obj, fieldnames=out_fieldnames)
                    csv_writer.writeheader()
                set_file_permissions(csv_file)

            with open(csv_file, mode="a") as file_obj:
                csv_writer = csv.DictWriter(file_obj, fieldnames=out_fieldnames)
                csv_writer.writerow(out_row)

    @staticmethod
    def process_information_elements(buffer: bytes) -> dict[Any, Any]:
        """
        Parse a 802.11 payload and returns a dict of IEs

        Does not handle headers or FCS.

        You must strip those before passing the payload in.
        """
        information_elements: dict[Any, Any] = {}

        if not buffer:
            return information_elements

        element_id = 0
        element_length = 0
        element_data = []
        is_index_byte = True
        is_length_byte = True
        index = 0
        for byte, last in flag_last_object(buffer):
            if is_index_byte:
                element_id = byte
                is_index_byte = False
                continue
            if is_length_byte:
                element_length = byte
                is_length_byte = False
                continue
            if index < element_length:
                index += 1
                element_data.append(byte)
            else:
                if element_id in [VENDOR_SPECIFIC_IE_TAG, IE_EXT_TAG]:
                    if element_id in information_elements:
                        information_elements[element_id].append(element_data)
                    else:
                        information_elements[element_id] = [element_data]
                else:
                    information_elements[element_id] = element_data

                index = 0
                is_index_byte = True
                is_length_byte = True
                element_data = []
                element_id = 0
                element_length = 0
                element_id = byte
                is_index_byte = False
                continue
            if last:
                if element_id in [VENDOR_SPECIFIC_IE_TAG, IE_EXT_TAG]:
                    if element_id in information_elements:
                        information_elements[element_id].append(element_data)
                    else:
                        information_elements[element_id] = [element_data]
                else:
                    information_elements[element_id] = element_data

        return information_elements

    def resolve_oui_manuf(self, mac: str, dot11_elt_dict: dict[Any, Any]) -> str:
        """Resolve client's manuf using manuf database and other heuristics"""
        log = logging.getLogger(inspect.stack()[0][3])

        oui_manuf = self.lookup.get_manuf(mac) if self.lookup else ""

        low_quality = "muratama"

        sanitize = {
            "intelwir": "Intel",
            "intelcor": "Intel",
            "samsunge": "Samsung",
            "samsungelect": "Samsung",
        }

        if (
            oui_manuf is None
            or oui_manuf.lower().startswith(low_quality)
            or oui_manuf.lower() in sanitize
        ) and VENDOR_SPECIFIC_IE_TAG in dot11_elt_dict:
            for element_data in dot11_elt_dict[VENDOR_SPECIFIC_IE_TAG]:
                try:
                    vendor_mac = f"{element_data[0]:02X}:{element_data[1]:02X}:{element_data[2]:02X}:00:00:00"
                    oui_manuf_vendor = (
                        self.lookup.get_manuf(vendor_mac) if self.lookup else None
                    )
                    if oui_manuf_vendor is not None:
                        matches = ("apple", "samsung", "intel")
                        if oui_manuf_vendor.lower().startswith(matches):
                            if oui_manuf_vendor.lower() in sanitize:
                                oui_manuf = sanitize.get(
                                    oui_manuf_vendor.lower(), oui_manuf_vendor
                                )
                            else:
                                oui_manuf = oui_manuf_vendor
                except IndexError:
                    log.debug(f"IndexError in {VENDOR_SPECIFIC_IE_TAG}")

        log.debug("finished oui lookup for %s: %s", mac, oui_manuf)
        return oui_manuf

    def resolve_vendor_specific_tag_chipset(
        self, dot11_elt_dict: dict[Any, Any]
    ) -> str:
        """Resolve client's chipset via heuristics of vendor specific tags"""
        log = logging.getLogger(inspect.stack()[0][3])
        chipset = ""
        manufs = []

        if VENDOR_SPECIFIC_IE_TAG in dot11_elt_dict:
            for element_data in dot11_elt_dict[VENDOR_SPECIFIC_IE_TAG]:
                try:
                    oui = f"{element_data[0]:02X}:{element_data[1]:02X}:{element_data[2]:02X}:00:00:00"
                    manufs.append(self.lookup.get_manuf(oui) if self.lookup else None)
                except IndexError:
                    log.debug(f"IndexError for {VENDOR_SPECIFIC_IE_TAG}")

        matches = ["broadcom", "qualcomm", "mediatek", "intel", "infineon"]
        _break = False
        for manufacturer in manufs:
            if manufacturer is None:
                continue
            for match in matches:
                if manufacturer.lower().startswith(match):
                    chipset = match.title()
                    _break = True
                    break
            if _break:
                break

        return chipset

    @staticmethod
    def analyze_ssid_ie(dot11_elt_dict: dict[Any, Any]) -> str:
        """Parse SSID Information Element from 802.11 association request.

        Extracts the network name (SSID) from the SSID parameter set IE.
        Handles both UTF-8 and Latin-1 encoded SSIDs for international character support.

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
                           from association request frame

        Returns:
            str: Network SSID name, or empty string if SSID IE not present

        Note:
            References IEEE 802.11-2020 Section 9.4.2.2 (SSID element)
        """
        out = ""
        if SSID_PARAMETER_SET_IE_TAG in dot11_elt_dict:
            try:
                ssid = bytes(dot11_elt_dict[SSID_PARAMETER_SET_IE_TAG]).decode("utf-8")
            except UnicodeDecodeError:
                ssid = bytes(dot11_elt_dict[SSID_PARAMETER_SET_IE_TAG]).decode(
                    "latin-1"
                )
            out = f"{ssid}"
        return out

    @staticmethod
    def analyze_ht_capabilities_ie(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Parse HT Capabilities Information Element from 802.11n association request.

        Extracts 802.11n (High Throughput) capabilities including spatial stream support
        by analyzing the MCS (Modulation and Coding Scheme) set octets. The number of
        spatial streams is determined by checking which MCS octets have non-zero values.

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
                           from association request frame

        Returns:
            List[Capability]: List containing two Capability objects:
                - dot11n: Whether 802.11n is supported (Supported/Not reported*)
                - dot11n_nss: Number of spatial streams (1-4)

        Note:
            References IEEE 802.11-2020 Section 9.4.2.56 (HT Capabilities element).
            MCS octets 1-4 (indices 3-6 in IE data) indicate spatial stream support.
        """
        dot11n = Capability(
            name="802.11n", value="Not reported*", db_key="dot11n", db_value=0
        )
        dot11n_nss = Capability(
            name="802.11n/HT NSS", value="", db_key="dot11n_nss", db_value=0
        )

        if HT_CAPABILITIES_IE_TAG in dot11_elt_dict:
            ht_data = dot11_elt_dict[HT_CAPABILITIES_IE_TAG]
            if len(ht_data) >= 7:
                spatial_streams = 0

                for mcs_octet in range(3, 7):
                    mcs_octet_value = ht_data[mcs_octet]

                    if mcs_octet_value & 255:
                        spatial_streams += 1

                dot11n.value = "Supported"
                dot11n.db_value = 1
                dot11n_nss.value = str(spatial_streams)
                dot11n_nss.db_value = spatial_streams
            else:
                dot11n.value = "Supported"
                dot11n.db_value = 1

        return [dot11n, dot11n_nss]

    @staticmethod
    def _parse_mcs_nss(
        octets: list[int], mcs_9_label: str, mcs_11_label: str
    ) -> tuple[int, list[str]]:
        """Parse MCS/NSS bit-pairs into (nss, sorted unique MCS labels).

        Each 2-bit pair encodes: 0b11 not supported, 0b00 MCS 0-7, 0b10 MCS 0-9,
        0b01 MCS 0-11. Callers pass the label for the 0b10 and 0b01 cases because
        VHT and HE use different ranges.
        """
        nss = 0
        mcs = []
        for octet in octets:
            for bit_position in (0, 2, 4, 6):
                bit1 = get_bit(octet, bit_position)
                bit2 = get_bit(octet, bit_position + 1)
                if bit1 and bit2:
                    continue
                if not bit1 and not bit2:
                    mcs.append("0-7")
                elif bit1 and not bit2:
                    mcs.append(mcs_9_label)
                else:
                    mcs.append(mcs_11_label)
                nss += 1
        return nss, sorted(set(mcs))

    @staticmethod
    def analyze_vht_capabilities_ie(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Parse VHT Capabilities Information Element from 802.11ac association request.

        Extracts 802.11ac (Very High Throughput) capabilities including spatial streams,
        MCS support, beamforming capabilities (SU/MU), and channel width support.

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
                           from association request frame

        Returns:
            List[Capability]: List containing Capability objects for:
                - dot11ac: Whether 802.11ac is supported
                - dot11ac_nss: Number of spatial streams
                - dot11ac_mcs: Maximum MCS index supported
                - dot11ac_su_bf: Single-user beamformee support
                - dot11ac_mu_bf: Multi-user beamformee support
                - dot11ac_160mhz: 160 MHz channel width support

        Note:
            References IEEE 802.11-2020 Section 9.4.2.158 (VHT Capabilities element)
        """
        dot11ac = Capability(
            name="802.11ac", value="Not reported*", db_key="dot11ac", db_value=0
        )
        dot11ac_nss = Capability(
            name="802.11ac/VHT NSS", value="", db_key="dot11ac_nss", db_value=0
        )
        dot11ac_mcs = Capability(
            name="802.11ac/VHT MCS", value="", db_key="dot11ac_mcs", db_value=""
        )
        dot11ac_su_bf = Capability(
            name="802.11ac/SU Beamformee",
            value="Not reported*",
            db_key="dot11ac_su_bf",
            db_value=-1,
        )
        dot11ac_mu_bf = Capability(
            name="802.11ac/MU Beamformee",
            value="Not reported*",
            db_key="dot11ac_mu_bf",
            db_value=-1,
        )
        dot11ac_bf_sts = Capability(db_key="dot11ac_bf_sts", db_value=0)
        dot11ac_160_mhz = Capability(
            name="802.11ac/160 MHz",
            value="Not reported*",
            db_key="dot11ac_160_mhz",
            db_value=-1,
        )

        if VHT_CAPABILITIES_IE_TAG in dot11_elt_dict:
            vht_caps = dot11_elt_dict[VHT_CAPABILITIES_IE_TAG]
            if len(vht_caps) < 12:
                return [
                    dot11ac,
                    dot11ac_nss,
                    dot11ac_mcs,
                    dot11ac_su_bf,
                    dot11ac_mu_bf,
                    dot11ac_160_mhz,
                    dot11ac_bf_sts,
                ]

            nss, mcs = Profiler._parse_mcs_nss([vht_caps[4], vht_caps[5]], "0-8", "0-9")
            mcs_list = ", ".join(mcs) if len(mcs) > 1 else (mcs[0] if mcs else "")
            dot11ac.value = "Supported"
            dot11ac.db_value = 1
            dot11ac_nss.value = str(nss)
            dot11ac_nss.db_value = nss
            dot11ac_mcs.value = mcs_list
            dot11ac_mcs.db_value = mcs_list

            mu_octet = vht_caps[2]
            su_octet = vht_caps[1]
            bf_sts_octet = vht_caps[1]
            onesixty = vht_caps[0]

            if get_bit(onesixty, 2):
                dot11ac_160_mhz.value = "Supported"
                dot11ac_160_mhz.db_value = 1
            else:
                dot11ac_160_mhz.value = "Not supported"
                dot11ac_160_mhz.db_value = 0

            beam_form_mask = 16

            if su_octet & beam_form_mask:
                dot11ac_su_bf.value = "Supported"
                dot11ac_su_bf.db_value = 1
            else:
                dot11ac_su_bf.value = "Not supported"
                dot11ac_su_bf.db_value = 0

            if mu_octet & beam_form_mask:
                dot11ac_mu_bf.value = "Supported"
                dot11ac_mu_bf.db_value = 1
            else:
                dot11ac_mu_bf.value = "Not supported"
                dot11ac_mu_bf.db_value = 0

            vht_bf_sts_binary_string = (
                f"{int(get_bit(bf_sts_octet, 7))}"
                f"{int(get_bit(bf_sts_octet, 6))}"
                f"{int(get_bit(bf_sts_octet, 5))}"
            )
            vht_bf_sts_value = int(vht_bf_sts_binary_string, base=2)
            dot11ac_bf_sts.db_value = vht_bf_sts_value

        return [
            dot11ac,
            dot11ac_nss,
            dot11ac_160_mhz,
            dot11ac_mcs,
            dot11ac_su_bf,
            dot11ac_mu_bf,
            dot11ac_bf_sts,
        ]

    @staticmethod
    def analyze_rm_capabilities_ie(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Parse RM (Radio Measurement) Capabilities IE for 802.11k support.

        Detects 802.11k radio resource measurement capabilities which enable clients
        to perform neighbor reports, beacons reports, and other RF measurements.

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
                           from association request frame

        Returns:
            List[Capability]: Single-element list with dot11k support status

        Note:
            References IEEE 802.11-2020 Section 9.4.2.38 (RRM Capabilities element).
            Many clients report 802.11k support but don't fully implement it.
        """
        dot11k = Capability(
            name="802.11k",
            value="Not reported* - treat with caution, many clients lie about this",
            db_key="dot11k",
            db_value=-1,
        )
        if RM_CAPABILITIES_IE_TAG in dot11_elt_dict:
            dot11k.value = "Supported"
            dot11k.db_value = 1

        return [dot11k]

    @staticmethod
    def analyze_ft_capabilities_ie(
        dot11_elt_dict: dict[Any, Any], ft_disabled: bool
    ) -> list[Capability]:
        """Parse FT (Fast Transition) Capabilities IE for 802.11r support.

        Detects 802.11r fast BSS transition support via mobility domain element.
        Can be disabled via ft_disabled flag for testing compatibility with legacy clients.

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
            ft_disabled: If True, suppresses FT advertising even if client supports it

        Returns:
            List[Capability]: Single-element list with dot11r support status

        Note:
            References IEEE 802.11-2020 Section 9.4.2.47 (Mobility Domain element)
        """
        dot11r = Capability(
            name="802.11r", value="Not reported*", db_key="dot11r", db_value=-1
        )
        if ft_disabled:
            dot11r.value = "Reporting disabled (--no11r option used)"
        elif FT_CAPABILITIES_IE_TAG in dot11_elt_dict:
            dot11r.value = "Supported"
            dot11r.db_value = 1
        else:
            pass

        return [dot11r]

    @staticmethod
    def analyze_extended_capabilities_ie(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Parse Extended Capabilities IE for 802.11v/aa/QoS feature support.

        Extracts extended capability flags from the bitmap including:
        - 802.11v BSS Transition Management (bit 19)
        - 802.11aa SCS - Stream Classification Service (bit 54)
        - QoS R1 MSCS - Mirrored Stream Classification Service (bit 85)

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
                           from association request frame

        Returns:
            List[Capability]: List containing:
                - dot11v: BSS Transition support
                - scs_support: SCS capability
                - mscs_support: MSCS capability

        Note:
            References IEEE 802.11-2020 Section 9.4.2.26 (Extended Capabilities element).
            Bit positions are specified in Table 9-153.
        """
        dot11v = Capability(
            name="802.11v", value="Not reported*", db_key="dot11v", db_value=-1
        )

        scs_support = Capability(
            name="802.11aa/SCS",
            value="Not reported*",
            db_key="dot11aa_scs_support",
            db_value=-1,
        )

        mscs_support = Capability(
            name="QoS R1/MSCS",
            value="Not reported*",
            db_key="qos_r1_mscs_support",
            db_value=-1,
        )

        if EXT_CAPABILITIES_IE_TAG in dot11_elt_dict:
            ext_cap_list = dot11_elt_dict[EXT_CAPABILITIES_IE_TAG]

            if len(ext_cap_list) >= 3:
                octet3 = ext_cap_list[2]
                bss_trans_support = int("00001000", 2)

                if octet3 & bss_trans_support:
                    dot11v.value = "Supported"
                    dot11v.db_value = 1
                else:
                    dot11v.value = "Not supported"
                    dot11v.db_value = 0

            if len(ext_cap_list) >= 7:
                octet7 = ext_cap_list[6]
                scs_bit = int("01000000", 2)

                if octet7 & scs_bit:
                    scs_support.value = "Supported"
                    scs_support.db_value = 1
                else:
                    scs_support.value = "Not supported"
                    scs_support.db_value = 0

            if len(ext_cap_list) >= 11:
                octet10 = ext_cap_list[10]
                mscs_bit = int("00100000", 2)

                if octet10 & mscs_bit:
                    mscs_support.value = "Supported"
                    mscs_support.db_value = 1
                else:
                    mscs_support.value = "Not supported"
                    mscs_support.db_value = 0

        return [dot11v, scs_support, mscs_support]

    @staticmethod
    def analyze_rsn_capabilities_ie(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Parse RSN (Robust Security Network) Capabilities IE from association request.

        Extracts security capabilities including 802.11w/MFP (Management Frame Protection),
        cipher suites (group and pairwise), and AKM (Authentication and Key Management) suites.
        Parses the RSN element structure to determine encryption and authentication methods.

        Args:
            dot11_elt_dict: Dictionary containing parsed 802.11 information elements
                           from association request frame

        Returns:
            List[Capability]: List containing four Capability objects:
                - dot11w: MFP support level (Not reported/Optional/Required)
                - group_cipher: Group cipher suite (CCMP, TKIP, GCMP-256, etc.)
                - pairwise_cipher: Pairwise cipher suites
                - akm_suite: Authentication methods (PSK, SAE, FT, etc.)

        Note:
            References IEEE 802.11-2020 Section 9.4.2.25 (RSN element).
            Handles malformed RSN IEs gracefully with debug logging.
        """
        dot11w = Capability(
            name="802.11w/MFP", value="Not reported", db_key="dot11w", db_value=0
        )

        group_cipher = Capability(
            name="Group Cipher",
            value="Not reported",
            db_key="group_cipher",
            db_value=0,
        )

        pairwise_cipher = Capability(
            name="Pairwise Cipher",
            value="Not reported",
            db_key="pairwise_cipher",
            db_value=0,
        )

        akm_suite = Capability(
            name="AKM", value="Not reported", db_key="akm", db_value=0
        )

        log = logging.getLogger("profiler")

        if RSN_CAPABILITIES_IE_TAG in dot11_elt_dict:
            rsn_cap_list = dot11_elt_dict[RSN_CAPABILITIES_IE_TAG]

            if len(rsn_cap_list) >= 8:
                try:
                    cipher_types = {
                        0: "Use group",
                        1: "WEP-40",
                        2: "TKIP",
                        3: "Reserved",
                        4: "CCMP-128",
                        5: "WEP-104",
                        6: "BIP-CMAC-128",
                        7: "Group not allowed",
                        8: "GCMP-128",
                        9: "GCMP-256",
                        10: "CCMP-256",
                        11: "BIP-GMAC-128",
                        12: "BIP-GMAC-256",
                        13: "BIP-CMAC-256",
                        14: "Reserved",
                        15: "Reserved",
                    }

                    if (
                        len(rsn_cap_list) >= 6
                        and rsn_cap_list[2] == 0x00
                        and rsn_cap_list[3] == 0x0F
                        and rsn_cap_list[4] == 0xAC
                    ):
                        group_suite_type = rsn_cap_list[5]
                        cipher_name = cipher_types.get(group_suite_type, "Unknown")
                        group_cipher.value = f"{cipher_name} ({group_suite_type})"
                        group_cipher.db_value = group_suite_type

                    if len(rsn_cap_list) >= 10:
                        pairwise_count = rsn_cap_list[6] | (rsn_cap_list[7] << 8)
                        offset = 8
                        pairwise_ciphers = []
                        pairwise_suite_types = []

                        for _i in range(pairwise_count):
                            if offset + 4 <= len(rsn_cap_list):
                                if (
                                    rsn_cap_list[offset] == 0x00
                                    and rsn_cap_list[offset + 1] == 0x0F
                                    and rsn_cap_list[offset + 2] == 0xAC
                                ):
                                    suite_type = rsn_cap_list[offset + 3]
                                    cipher_name = cipher_types.get(
                                        suite_type, "Unknown"
                                    )
                                    pairwise_ciphers.append(
                                        f"{cipher_name} ({suite_type})"
                                    )
                                    pairwise_suite_types.append(suite_type)

                                offset += 4
                            else:
                                break

                        if pairwise_ciphers:
                            pairwise_cipher.value = ", ".join(pairwise_ciphers)
                            pairwise_cipher.db_value = pairwise_suite_types[0]

                        if offset + 2 <= len(rsn_cap_list):
                            akm_count = rsn_cap_list[offset] | (
                                rsn_cap_list[offset + 1] << 8
                            )
                            offset += 2

                            akm_types = {
                                0: "Reserved",
                                1: ".1X-SHA-1",
                                2: "PSK",
                                3: "FT-.1X-SHA-256",
                                4: "FT-PSK",
                                5: ".1X-SHA-256",
                                6: "PSK-SHA-256",
                                7: "TDLS-SHA-256",
                                8: "SAE",
                                9: "FT-SAE",
                                10: "APPeerKey",
                                11: ".1X-SuiteB-SHA-256",
                                12: ".1X-CNSA-SHA-384",
                                13: "FT-.1X-SHA-384",
                                14: "FILS-SHA-256",
                                15: "FILS-SHA-384",
                                16: "FT-FILS-SHA-256",
                                17: "FT-FILS-SHA-384",
                                18: "OWE",
                                19: "FT-PSK-SHA-384",
                                20: "PSK-SHA-384",
                                21: "PASN",
                                22: "FT-.1X-SHA-384",
                                23: ".1X-SHA-384",
                                24: "SAE-GDH",
                                25: "FT-SAE-GDH",
                            }

                            akm_suites = []
                            akm_suite_types = []

                            for _i in range(akm_count):
                                if offset + 4 <= len(rsn_cap_list):
                                    if (
                                        rsn_cap_list[offset] == 0x00
                                        and rsn_cap_list[offset + 1] == 0x0F
                                        and rsn_cap_list[offset + 2] == 0xAC
                                    ):
                                        akm_type = rsn_cap_list[offset + 3]
                                        akm_name = akm_types.get(akm_type, "Unknown")
                                        akm_suites.append(f"{akm_name} ({akm_type})")
                                        akm_suite_types.append(akm_type)

                                    offset += 4
                                else:
                                    break

                            if akm_suites:
                                akm_suite.value = ", ".join(akm_suites)
                                akm_suite.db_value = akm_suite_types[0]

                        if offset + 2 <= len(rsn_cap_list):
                            rsn_capabilities = rsn_cap_list[offset] | (
                                rsn_cap_list[offset + 1] << 8
                            )

                            if rsn_capabilities & 0x0080:
                                dot11w.value = "Supported"
                                dot11w.db_value = 1
                            else:
                                dot11w.value = "Not supported"

                except (IndexError, ValueError) as error:
                    log.debug(
                        "Malformed RSN IE in frame, skipping cipher suite parsing: %s",
                        error,
                    )

        return [group_cipher, pairwise_cipher, akm_suite, dot11w]

    @staticmethod
    def analyze_rsnx_ie(dot11_elt_dict: dict[Any, Any]) -> list[Capability]:
        """Check for RSNX capabilities (SAE H2E)"""
        rsnx_sae_h2e = Capability(
            name="RSNX SAE H2E",
            value="Not reported",
            db_key="rsnx_sae_h2e",
            db_value=-1,
        )

        if RSNX_TAG in dot11_elt_dict:
            rsnx_data = dot11_elt_dict[RSNX_TAG]
            if len(rsnx_data) > 0:
                rsnx_byte = rsnx_data[0]
                if (rsnx_byte >> 5) & 1:
                    rsnx_sae_h2e.value = "Supported"
                    rsnx_sae_h2e.db_value = 1
                else:
                    rsnx_sae_h2e.value = "Not supported"
                    rsnx_sae_h2e.db_value = 0

        return [rsnx_sae_h2e]

    @staticmethod
    def analyze_power_capability_ie(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Check for supported power capabilities"""
        max_power_cap = Capability(
            name="Max Power",
            value="Not reported",
            db_key="max_power",
            db_value=0,
        )
        min_power_cap = Capability(
            db_key="min_power",
            db_value=0,
        )

        if POWER_MIN_MAX_IE_TAG in dot11_elt_dict:
            power_data = dot11_elt_dict[POWER_MIN_MAX_IE_TAG]
            if len(power_data) >= 2:
                max_power = power_data[1]
                min_power = power_data[0]

                if min_power > 127:
                    signed_min_power = (256 - min_power) * (-1)
                else:
                    signed_min_power = min_power

                if max_power > 127:
                    signed_max_power = (256 - max_power) * (-1)
                else:
                    signed_max_power = max_power

                max_power_cap.value = f"{signed_max_power} dBm"
                max_power_cap.db_value = signed_max_power
                min_power_cap.value = f"{signed_min_power} dBm"
                min_power_cap.db_value = signed_min_power

        return [max_power_cap, min_power_cap]

    @staticmethod
    def analyze_supported_channels_ie(
        dot11_elt_dict: dict[Any, Any], is_6ghz: bool
    ) -> list[Capability]:
        """Check supported channels"""
        supported_channels = Capability(
            name="Supported Channels",
            value="Not reported",
            db_key="supported_channels",
            db_value=[],
        )
        number_of_supported_channels = Capability(
            name="Number of Channels",
            value=0,
        )
        if SUPPORTED_CHANNELS_IE_TAG in dot11_elt_dict:
            channel_sets_list = dot11_elt_dict[SUPPORTED_CHANNELS_IE_TAG]
            channel_list = []

            is_2ghz = False
            is_5ghz = False

            while len(channel_sets_list) >= 2:
                start_channel = channel_sets_list.pop(0)
                channel_range = channel_sets_list.pop(0)

                if start_channel > 14 or is_6ghz:
                    if not is_6ghz:
                        is_5ghz = True
                    channel_multiplier = 4
                else:
                    is_2ghz = True
                    channel_multiplier = 1

                number_of_supported_channels.value += channel_range
                for i in range(channel_range):
                    channel_list.append(start_channel + (i * channel_multiplier))

            ranges = []
            placeholder = []
            for index, channel in enumerate(channel_list):
                if index == 0:
                    placeholder.append(channel)
                    continue
                if is_2ghz and is_5ghz:
                    if channel < 15:
                        channel_multiplier = 1
                    else:
                        channel_multiplier = 4
                if channel - placeholder[-1] == channel_multiplier:
                    placeholder.append(channel)
                    if channel == channel_list[-1]:
                        ranges.append(placeholder)
                else:
                    ranges.append(placeholder)
                    placeholder = []
                    placeholder.append(channel)

            channel_ranges = []
            for _range in ranges:
                if _range:
                    channel_ranges.append(f"{_range[0]}-{_range[-1]}")

            supported_channels.value = f"{', '.join(channel_ranges)}**"
            supported_channels.db_value = channel_list

        return [supported_channels, number_of_supported_channels]

    @staticmethod
    def analyze_operating_classes(
        dot11_elt_dict: dict[Any, Any],
    ) -> list[Capability]:
        """Check if 6 GHz is a supported alternative operating class"""
        six_ghz_operating_class_cap = Capability(
            db_key="six_ghz_operating_class_supported",
            db_value=0,
        )

        supported_6ghz_alternative_operating_classes = []
        six_ghz_alternative_operating_classes = [131, 132, 133, 134, 135]
        if SUPPORTED_OPERATING_CLASSES_IE_TAG in dot11_elt_dict:
            supported_operating_classes = dot11_elt_dict[
                SUPPORTED_OPERATING_CLASSES_IE_TAG
            ]
            if supported_operating_classes:
                supported_operating_classes.pop(0)
            for alternative_operating_class in supported_operating_classes:
                if alternative_operating_class in six_ghz_alternative_operating_classes:
                    supported_6ghz_alternative_operating_classes.append(
                        alternative_operating_class
                    )

        if supported_6ghz_alternative_operating_classes:
            six_ghz_operating_class_cap.name = "6 GHz Operating Class"
            six_ghz_operating_class_cap.value = "Supported"
            six_ghz_operating_class_cap.db_value = 1

        return [six_ghz_operating_class_cap]

    @staticmethod
    def analyze_extension_ies(
        dot11_elt_dict: dict[Any, Any], he_disabled: bool, be_disabled: bool
    ) -> list[Capability]:
        """Check for 802.11ax and 802.11be support"""
        dot11ax = Capability(
            name="802.11ax",
            value="Not reported*",
            db_key="dot11ax",
            db_value=0,
        )
        dot11ax_six_ghz = Capability(
            db_key="dot11ax_six_ghz",
            db_value=0,
        )
        dot11ax_punctured_preamble = Capability(
            name="802.11ax/Punctured Preamble",
            value="Not reported*",
            db_key="dot11ax_punctured_preamble",
            db_value=-1,
        )
        dot11ax_he_su_beamformee = Capability(
            name="802.11ax/SU Beamformee",
            value="Not reported*",
            db_key="dot11ax_he_su_beamformee",
            db_value=-1,
        )
        dot11ax_he_beamformee_sts = Capability(
            db_key="dot11ax_he_beamformee_sts", db_value=0
        )
        dot11ax_nss = Capability(
            name="802.11ax/HE NSS", value="", db_key="dot11ax_nss", db_value=0
        )
        dot11ax_mcs = Capability(
            name="802.11ax/HE MCS", value="", db_key="dot11ax_mcs", db_value=""
        )
        dot11ax_twt = Capability(
            name="802.11ax/TWT",
            value="Not reported*",
            db_key="dot11ax_twt",
            db_value=-1,
        )
        dot11ax_uora = Capability(
            name="802.11ax/UORA",
            value="Not reported*",
            db_key="dot11ax_uora",
            db_value=-1,
        )
        dot11ax_bsr = Capability(
            name="802.11ax/BSR",
            value="Not reported*",
            db_key="dot11ax_bsr",
            db_value=-1,
        )
        dot11ax_he_er_su_ppdu = Capability(
            name="802.11ax/HE ER SU PPDU",
            value="Not reported*",
            db_key="dot11ax_he_er_su_ppdu",
            db_value=-1,
        )
        dot11ax_spatial_reuse = Capability(db_key="dot11ax_spatial_reuse", db_value=0)
        dot11ax_160_mhz = Capability(
            name="802.11ax/160 MHz",
            value="Not reported*",
            db_key="dot11ax_160_mhz",
            db_value=-1,
        )

        log = logging.getLogger("profiler")

        if he_disabled:
            dot11ax.value = "Reporting disabled (--no11ax option used)"
        else:
            if IE_EXT_TAG in dot11_elt_dict:
                ext_ie_ids = [
                    int(str(element_data[0]))
                    for element_data in dot11_elt_dict[IE_EXT_TAG]
                    if element_data
                ]
                log.debug(
                    f"Extension IEs (tag 255) found: {ext_ie_ids} (35=HE Caps, 36=HE Op, 39=6GHz, 107=MLE, 108=EHT Caps)"
                )

                for element_data in dot11_elt_dict[IE_EXT_TAG]:
                    if not element_data:
                        continue
                    ext_ie_id = int(str(element_data[0]))

                    if ext_ie_id == HE_CAPABILITIES_IE_EXT_TAG:
                        if len(element_data) < 20:
                            log.debug(
                                "Skipping truncated HE Capabilities IE (%d bytes)",
                                len(element_data),
                            )
                            continue

                        dot11ax.value = "Supported"
                        dot11ax.db_value = 1

                        nss, mcs_sorted = Profiler._parse_mcs_nss(
                            [element_data[18], element_data[19]], "0-9", "0-11"
                        )
                        mcs_str = (
                            ", ".join(mcs_sorted)
                            if len(mcs_sorted) > 1
                            else (mcs_sorted[0] if mcs_sorted else "")
                        )
                        dot11ax.value = "Supported"
                        dot11ax_mcs.value = mcs_str
                        dot11ax_mcs.db_value = mcs_str
                        dot11ax_nss.value = str(nss)
                        dot11ax_nss.db_value = nss

                        onesixty_octet = element_data[7]
                        if get_bit(onesixty_octet, 3):
                            dot11ax_160_mhz.value = "Supported"
                            dot11ax_160_mhz.db_value = 1
                        else:
                            dot11ax_160_mhz.value = "Not supported"
                            dot11ax_160_mhz.db_value = 0

                        twt_octet = element_data[1]
                        if get_bit(twt_octet, 1):
                            dot11ax_twt.value = "Supported"
                            dot11ax_twt.db_value = 1
                        else:
                            dot11ax_twt.value = "Not supported"
                            dot11ax_twt.db_value = 0

                        puncture_preamble_support = any(
                            get_bit(element_data[8], bit_position)
                            for bit_position in range(4)
                        )
                        if puncture_preamble_support:
                            dot11ax_punctured_preamble.value = "Supported"
                            dot11ax_punctured_preamble.db_value = 1
                        else:
                            dot11ax_punctured_preamble.value = "Not supported"
                            dot11ax_punctured_preamble.db_value = 0

                        su_beamformee_support = get_bit(element_data[11], 0)
                        if su_beamformee_support:
                            dot11ax_he_su_beamformee.value = "Supported"
                            dot11ax_he_su_beamformee.db_value = 1
                        else:
                            dot11ax_he_su_beamformee.value = "Not supported"
                            dot11ax_he_su_beamformee.db_value = 0

                        he_bf_sts_octet = element_data[11]
                        he_bf_sts_value = (
                            (int(get_bit(he_bf_sts_octet, 4)) << 2)
                            | (int(get_bit(he_bf_sts_octet, 3)) << 1)
                            | int(get_bit(he_bf_sts_octet, 2))
                        )
                        dot11ax_he_beamformee_sts.db_value = he_bf_sts_value

                        he_er_su_ppdu_support = get_bit(element_data[15], 0)
                        if he_er_su_ppdu_support:
                            dot11ax_he_er_su_ppdu.value = "Supported"
                            dot11ax_he_er_su_ppdu.db_value = 1
                        else:
                            dot11ax_he_er_su_ppdu.value = "Not supported"
                            dot11ax_he_er_su_ppdu.db_value = 0

                        uora_support = get_bit(element_data[4], 2)
                        if uora_support:
                            dot11ax_uora.value = "Supported"
                            dot11ax_uora.db_value = 1
                        else:
                            dot11ax_uora.value = "Not supported"
                            dot11ax_uora.db_value = 0

                        bsr_support = get_bit(element_data[3], 3)
                        if bsr_support:
                            dot11ax_bsr.value = "Supported"
                            dot11ax_bsr.db_value = 1
                        else:
                            dot11ax_bsr.value = "Not supported"
                            dot11ax_bsr.db_value = 0
                        continue

                    if ext_ie_id == HE_SPATIAL_REUSE_IE_EXT_TAG:
                        dot11ax_spatial_reuse.db_value = 1

                    if ext_ie_id == HE_6_GHZ_BAND_CAP_IE_EXT_TAG:
                        dot11ax_six_ghz.name = "6 GHz Capability"
                        dot11ax_six_ghz.value = "Supported"
                        dot11ax_six_ghz.db_value = 1

                    if ext_ie_id == HE_CAPABILITIES_IE_EXT_TAG:
                        dot11ax.value = "Supported"
                        dot11ax.db_value = 1

        dot11be = Capability(
            name="802.11be",
            value="Not reported*",
            db_key="dot11be",
            db_value=0,
        )
        dot11be_nss = Capability(
            name="802.11be/EHT NSS",
            value="",
            db_key="dot11be_nss",
            db_value=0,
        )
        dot11be_mcs = Capability(
            name="802.11be/EHT MCS",
            value="",
            db_key="dot11be_mcs",
            db_value="",
        )
        dot11be_320_mhz = Capability(
            name="802.11be/320 MHz in 6 GHz",
            value="Not reported*",
            db_key="dot11be_320_mhz",
            db_value=-1,
        )

        dot11be_epcs = Capability(
            name="802.11be/EPCS Support",
            value="Not reported*",
            db_key="dot11be_epcs_support",
            db_value=-1,
        )
        dot11be_om_control = Capability(
            name="802.11be/EHT OM Control",
            value="Not reported*",
            db_key="dot11be_om_support",
            db_value=-1,
        )
        dot11be_rtwt = Capability(
            name="802.11be/R-TWT Support",
            value="Not reported*",
            db_key="dot11be_rtwt_support",
            db_value=-1,
        )
        dot11be_scs_traffic = Capability(
            name="802.11be/SCS Traffic Desc",
            value="Not reported*",
            db_key="dot11be_scs_traffic_description_support",
            db_value=-1,
        )

        dot11be_su_beamformee = Capability(
            name="802.11be/SU Beamformee",
            value="Not reported*",
            db_key="dot11be_su_beamformee",
            db_value=-1,
        )
        dot11be_mcs15_support = Capability(
            name="802.11be/EHT-MCS 15 In MRU",
            value="Not reported*",
            db_key="dot11be_mcs15_support",
            db_value=-1,
        )
        dot11be_eht_dup_6ghz = Capability(
            name="802.11be/EHT DUP (MCS 14) 6 GHz",
            value="Not reported*",
            db_key="dot11be_mcs14_support",
            db_value=-1,
        )

        dot11be_mle = Capability(
            name="802.11be/MLE",
            value="Not reported*",
            db_key="dot11be_mle",
            db_value=-1,
        )

        dot11be_mle_mlc_type = Capability(
            name="802.11be/MLE/MLC Type",
            value="Not reported*",
            db_key="dot11be_mle_mlc_type",
            db_value=-1,
        )

        dot11be_mle_emlsr_support = Capability(
            name="802.11be/MLE/EMLSR",
            value="Not reported*",
            db_key="dot11be_mle_emlsr_support",
            db_value=-1,
        )

        dot11be_mle_emlsr_padding_delay = Capability(
            name="802.11be/MLE/EMLSR Padding Delay",
            value="Not reported*",
            db_key="dot11be_mle_emlsr_padding_delay",
            db_value=-1,
        )

        dot11be_mle_emlsr_transition_delay = Capability(
            name="802.11be/MLE/EMLSR Transition Delay",
            value="Not reported*",
            db_key="dot11be_mle_emlsr_transition_delay",
            db_value=-1,
        )

        dot11be_mle_emlmr_support = Capability(
            name="802.11be/MLE/EMLMR",
            value="Not reported*",
            db_key="dot11be_mle_emlmr_support",
            db_value=-1,
        )

        dot11be_mle_max_simultaneous_links = Capability(
            name="802.11be/MLE/Max Sim. Links",
            value="Not reported*",
            db_key="dot11be_mle_max_simultaneous_links",
            db_value=-1,
        )

        dot11be_mle_t2lm_negotiation_support = Capability(
            name="802.11be/MLE/T2LM Negot.",
            value="Not reported*",
            db_key="dot11be_mle_t2lm_negotiation_support",
            db_value=-1,
        )

        dot11be_mle_link_reconfig_support = Capability(
            name="802.11be/MLE/Link Reconfig",
            value="Not reported*",
            db_key="dot11be_mle_link_reconfig_support",
            db_value=-1,
        )

        if be_disabled:
            dot11be.value = "Reporting disabled (--no11be option used)"
        else:
            if IE_EXT_TAG in dot11_elt_dict:
                for element_data in dot11_elt_dict[IE_EXT_TAG]:
                    if not element_data:
                        continue
                    ext_ie_id = int(str(element_data[0]))

                    if ext_ie_id == EHT_CAPABILITIES_IE_EXT_TAG:
                        dot11be.value = "Supported"
                        dot11be.db_value = 1

                        if len(element_data) >= 3:
                            eht_mac_caps = element_data[1] | (element_data[2] << 8)

                            if eht_mac_caps & 0x0001:
                                dot11be_epcs.value = "Supported"
                                dot11be_epcs.db_value = 1
                            else:
                                dot11be_epcs.value = "Not supported"
                                dot11be_epcs.db_value = 0

                            if eht_mac_caps & 0x0002:
                                dot11be_om_control.value = "Supported"
                                dot11be_om_control.db_value = 1
                            else:
                                dot11be_om_control.value = "Not supported"
                                dot11be_om_control.db_value = 0

                            if eht_mac_caps & 0x0010:
                                dot11be_rtwt.value = "Supported"
                                dot11be_rtwt.db_value = 1
                            else:
                                dot11be_rtwt.value = "Not supported"
                                dot11be_rtwt.db_value = 0

                            if eht_mac_caps & 0x0020:
                                dot11be_scs_traffic.value = "Supported"
                                dot11be_scs_traffic.db_value = 1
                            else:
                                dot11be_scs_traffic.value = "Not supported"
                                dot11be_scs_traffic.db_value = 0

                        if len(element_data) >= 5:
                            eht_phy_bits_0_15 = element_data[3] | (element_data[4] << 8)

                            if eht_phy_bits_0_15 & 0x0040:
                                dot11be_su_beamformee.value = "Supported"
                                dot11be_su_beamformee.db_value = 1
                            else:
                                dot11be_su_beamformee.value = "Not supported"
                                dot11be_su_beamformee.db_value = 0

                            if eht_phy_bits_0_15 & 0x0002:
                                dot11be_320_mhz.value = "Supported"
                                dot11be_320_mhz.db_value = 1
                            else:
                                dot11be_320_mhz.value = "Not supported"
                                dot11be_320_mhz.db_value = 0

                        if len(element_data) >= 11:
                            eht_phy_bits_40_63 = (
                                element_data[8]
                                | (element_data[9] << 8)
                                | (element_data[10] << 16)
                            )

                            mcs15_bits = (eht_phy_bits_40_63 & 0x007800) >> 11
                            if mcs15_bits > 0:
                                dot11be_mcs15_support.value = "Supported"
                                dot11be_mcs15_support.db_value = mcs15_bits
                            else:
                                dot11be_mcs15_support.value = "Not supported"
                                dot11be_mcs15_support.db_value = 0

                            if eht_phy_bits_40_63 & 0x008000:
                                dot11be_eht_dup_6ghz.value = "Supported"
                                dot11be_eht_dup_6ghz.db_value = 1
                            else:
                                dot11be_eht_dup_6ghz.value = "Not supported"
                                dot11be_eht_dup_6ghz.db_value = 0

                        if len(element_data) >= 15:
                            mcs_nss_offset = 12

                            if len(element_data) >= mcs_nss_offset + 3:
                                nss = 0
                                mcs = []

                                for byte_idx in range(3):
                                    byte_val = element_data[mcs_nss_offset + byte_idx]
                                    rx_nss = byte_val & 0x0F

                                    if rx_nss < 15:
                                        nss = max(nss, rx_nss)

                                    if byte_idx == 0 and rx_nss > 0:
                                        mcs.append("0-9")
                                    elif byte_idx == 1 and rx_nss > 0:
                                        mcs.append("10-11")
                                    elif byte_idx == 2 and rx_nss > 0:
                                        mcs.append("12-13")

                                if nss > 0:
                                    mcs = sorted(set(mcs))
                                    mcs_str = (
                                        ", ".join(mcs)
                                        if len(mcs) > 1
                                        else mcs[0]
                                        if mcs
                                        else ""
                                    )

                                    if mcs_str:
                                        dot11be_nss.value = str(nss)
                                        dot11be_nss.db_value = nss
                                        dot11be_mcs.value = mcs_str
                                        dot11be_mcs.db_value = mcs_str

                    if ext_ie_id == MLE_EXT_TAG:
                        dot11be_mle.value = "Supported"
                        dot11be_mle.db_value = 1

                        if len(element_data) >= 3:
                            mlc_control = element_data[1] | (element_data[2] << 8)

                            mlc_type_val = mlc_control & 0x0007
                            dot11be_mle_mlc_type.value = str(mlc_type_val)
                            dot11be_mle_mlc_type.db_value = mlc_type_val

                            eml_capa_present = (mlc_control & 0x0080) != 0
                            mld_capa_present = (mlc_control & 0x0100) != 0

                            if len(element_data) < 4:
                                continue

                            element_data[3]
                            offset = 4

                            if mlc_type_val == 0:
                                offset += 6

                            if mlc_control & 0x0010:
                                offset += 1
                            if mlc_control & 0x0020:
                                offset += 1
                            if mlc_control & 0x0040:
                                offset += 2

                            if eml_capa_present and offset + 2 <= len(element_data):
                                eml_caps = element_data[offset] | (
                                    element_data[offset + 1] << 8
                                )
                                offset += 2

                                if eml_caps & 0x0001:
                                    dot11be_mle_emlsr_support.value = "Supported"
                                    dot11be_mle_emlsr_support.db_value = 1
                                else:
                                    dot11be_mle_emlsr_support.value = "Not supported"
                                    dot11be_mle_emlsr_support.db_value = 0

                                padding_val = (eml_caps >> 1) & 0x0007
                                dot11be_mle_emlsr_padding_delay.value = str(padding_val)
                                dot11be_mle_emlsr_padding_delay.db_value = padding_val

                                transition_val = (eml_caps >> 4) & 0x0007
                                dot11be_mle_emlsr_transition_delay.value = str(
                                    transition_val
                                )
                                dot11be_mle_emlsr_transition_delay.db_value = (
                                    transition_val
                                )

                                if eml_caps & 0x0080:
                                    dot11be_mle_emlmr_support.value = "Supported"
                                    dot11be_mle_emlmr_support.db_value = 1
                                else:
                                    dot11be_mle_emlmr_support.value = "Not supported"
                                    dot11be_mle_emlmr_support.db_value = 0

                            if mld_capa_present and offset + 2 <= len(element_data):
                                mld_caps = element_data[offset] | (
                                    element_data[offset + 1] << 8
                                )

                                max_links_val = mld_caps & 0x000F
                                dot11be_mle_max_simultaneous_links.value = str(
                                    max_links_val
                                )
                                dot11be_mle_max_simultaneous_links.db_value = (
                                    max_links_val
                                )

                                t2lm_val = (mld_caps >> 5) & 0x0003
                                dot11be_mle_t2lm_negotiation_support.value = str(
                                    t2lm_val
                                )
                                dot11be_mle_t2lm_negotiation_support.db_value = t2lm_val

                                if mld_caps & 0x2000:
                                    dot11be_mle_link_reconfig_support.value = (
                                        "Supported"
                                    )
                                    dot11be_mle_link_reconfig_support.db_value = 1
                                else:
                                    dot11be_mle_link_reconfig_support.value = (
                                        "Not supported"
                                    )
                                    dot11be_mle_link_reconfig_support.db_value = 0

        return [
            dot11ax,
            dot11ax_nss,
            dot11ax_mcs,
            dot11ax_twt,
            dot11ax_uora,
            dot11ax_bsr,
            dot11ax_punctured_preamble,
            dot11ax_he_su_beamformee,
            dot11ax_he_beamformee_sts,
            dot11ax_he_er_su_ppdu,
            dot11ax_six_ghz,
            dot11ax_160_mhz,
            dot11be,
            dot11be_nss,
            dot11be_mcs,
            dot11be_320_mhz,
            dot11be_su_beamformee,
            dot11be_epcs,
            dot11be_om_control,
            dot11be_rtwt,
            dot11be_scs_traffic,
            dot11be_mcs15_support,
            dot11be_eht_dup_6ghz,
            dot11be_mle,
            dot11be_mle_mlc_type,
            dot11be_mle_emlsr_support,
            dot11be_mle_emlsr_padding_delay,
            dot11be_mle_emlsr_transition_delay,
            dot11be_mle_emlmr_support,
            dot11be_mle_max_simultaneous_links,
            dot11be_mle_t2lm_negotiation_support,
            dot11be_mle_link_reconfig_support,
        ]

    def analyze_assoc_req(
        self, frame: Any, is_6ghz: bool
    ) -> tuple[str, str, str, list[Capability]]:
        """Analyze 802.11 association request frame to extract client capabilities.

        This is the main analysis function that orchestrates parsing of all information
        elements (IEs) from an association request frame to build a comprehensive profile
        of the client's Wi-Fi capabilities including PHY layer support (802.11n/ac/ax/be),
        security features, power management, channel support, and vendor-specific features.

        Args:
            frame: Scapy Dot11 packet containing the association request
            is_6ghz: Whether the client is associating on a 6 GHz channel

        Returns:
            Tuple[str, str, list]: Three-element tuple containing:
                - client_mac (str): Client MAC address (with randomization detection)
                - oui_manuf (str): OUI manufacturer lookup result
                - capabilities (list): List of Capability objects for all detected features

        Note:
            Calls all analyze_*_ie() static methods to parse individual IEs.
            Handles both 2.4/5 GHz and 6 GHz band differences.
            References IEEE 802.11-2020 Section 9.3.3.6 (Association Request frame format)
        """
        log = logging.getLogger(inspect.stack()[0][3])

        ie_buffer = bytes(frame.payload)

        ie_buffer = ie_buffer[24:]

        ie_buffer = ie_buffer[4:]

        if frame.haslayer(Dot11FCS):
            ie_buffer = ie_buffer[:-4]

        dot11_elt_dict = self.process_information_elements(ie_buffer)

        log.debug(
            "%s IEs detected in assoc req from %s: %s",
            len(dot11_elt_dict),
            frame.addr2,
            dot11_elt_dict.keys(),
        )

        oui_manuf = self.resolve_oui_manuf(frame.addr2, dot11_elt_dict)

        chipset = self.resolve_vendor_specific_tag_chipset(dot11_elt_dict)

        ssid = self.analyze_ssid_ie(dot11_elt_dict)

        capabilities = []

        capabilities += self.analyze_rm_capabilities_ie(dot11_elt_dict)

        capabilities += self.analyze_ft_capabilities_ie(
            dot11_elt_dict, self.ft_disabled
        )

        capabilities += self.analyze_extended_capabilities_ie(dot11_elt_dict)

        capabilities += self.analyze_rsn_capabilities_ie(dot11_elt_dict)

        capabilities += self.analyze_rsnx_ie(dot11_elt_dict)

        capabilities += self.analyze_ht_capabilities_ie(dot11_elt_dict)

        capabilities += self.analyze_vht_capabilities_ie(dot11_elt_dict)

        capabilities += self.analyze_extension_ies(
            dot11_elt_dict, self.he_disabled, self.be_disabled
        )

        capabilities += self.analyze_operating_classes(dot11_elt_dict)

        capabilities += self.analyze_power_capability_ie(dot11_elt_dict)

        capabilities += self.analyze_supported_channels_ie(dot11_elt_dict, is_6ghz)

        return ssid, oui_manuf, chipset, capabilities
