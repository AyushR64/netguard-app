import ctypes
import os
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

import psutil
from nfstream import NFStreamer
from nfstream.streamer import is_interface

from app.inference import InferenceEngine
from app.webhook_client import WebhookClient
from app.window_buffer import RollingWindowBuffer


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint32),
]


def _lookup_windows_friendly_name(dev_name: str) -> str:
    """Resolve a Windows Npcap GUID to its friendly adapter name (e.g., Wi-Fi)."""
    if sys.platform != "win32":
        return ""
    start = dev_name.find("{")
    end = dev_name.find("}")
    if start == -1 or end == -1 or end <= start:
        return ""

    guid = dev_name[start : end + 1]
    reg_path = (
        r"SYSTEM\CurrentControlSet\Control\Network"
        r"\{4D36E972-E325-11CE-BFC1-08002BE10318}"
        f"\\{guid}\\Connection"
    )
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
            val, _ = winreg.QueryValueEx(key, "Name")
            return str(val)
    except Exception:
        return ""


def _discover_windows_interfaces() -> Dict[str, str]:
    """Query Npcap's wpcap.dll directly and map readable labels to NFStream-valid sources."""
    mapping: Dict[str, str] = {}
    if sys.platform != "win32":
        return mapping

    npcap_dir = r"C:\Windows\System32\Npcap"
    if os.path.isdir(npcap_dir) and hasattr(os, "add_dll_directory"):
        try:
            os.add_dll_directory(npcap_dir)
        except Exception:
            pass

    wpcap = None
    for dll_path in (os.path.join(npcap_dir, "wpcap.dll"), "wpcap.dll"):
        try:
            wpcap = ctypes.CDLL(dll_path)
            break
        except OSError:
            continue

    if wpcap is None:
        return mapping

    wpcap.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p]
    wpcap.pcap_findalldevs.restype = ctypes.c_int
    wpcap.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
    wpcap.pcap_freealldevs.restype = None

    alldevs = ctypes.POINTER(_PcapIf)()
    errbuf = ctypes.create_string_buffer(256)

    if wpcap.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        return mapping

    try:
        curr = alldevs
        while curr:
            node = curr.contents
            dev_name = node.name.decode("utf-8", errors="ignore") if node.name else ""
            dev_desc = node.description.decode("utf-8", errors="ignore") if node.description else ""
            friendly = _lookup_windows_friendly_name(dev_name)

            valid_source = None
            for candidate in (dev_name, dev_desc, friendly):
                if candidate:
                    try:
                        matched = is_interface(candidate)
                        if matched:
                            valid_source = matched
                            break
                    except Exception:
                        pass

            if valid_source:
                if friendly and dev_desc and friendly.lower() not in dev_desc.lower():
                    label = f"{friendly} ({dev_desc})"
                elif friendly:
                    label = friendly
                elif dev_desc:
                    label = dev_desc
                else:
                    label = dev_name

                if label not in mapping:
                    mapping[label] = valid_source

            curr = node.next
    finally:
        if alldevs:
            wpcap.pcap_freealldevs(alldevs)

    return mapping


def _build_tcp_flags(flow: Any, prefix: str) -> int:
    """Reconstruct standard NetFlow TCP_FLAGS bitmask from NFStream packet flag counters."""
    flags = 0
    if getattr(flow, f"{prefix}_fin_packets", 0) > 0:
        flags |= 1
    if getattr(flow, f"{prefix}_syn_packets", 0) > 0:
        flags |= 2
    if getattr(flow, f"{prefix}_rst_packets", 0) > 0:
        flags |= 4
    if getattr(flow, f"{prefix}_psh_packets", 0) > 0:
        flags |= 8
    if getattr(flow, f"{prefix}_ack_packets", 0) > 0:
        flags |= 16
    if getattr(flow, f"{prefix}_urg_packets", 0) > 0:
        flags |= 32
    return flags


def extract_netflow_features(flow: Any) -> Dict[str, float]:
    """Map an NFStream flow object to the exact 15 NetFlow v3 training columns."""
    return {
        "PROTOCOL": float(getattr(flow, "protocol", 0)),
        "L4_SRC_PORT": float(getattr(flow, "src_port", 0)),
        "L4_DST_PORT": float(getattr(flow, "dst_port", 0)),
        "FLOW_DURATION_MILLISECONDS": float(getattr(flow, "bidirectional_duration_ms", 0.0)),
        "IN_BYTES": float(getattr(flow, "src2dst_bytes", 0.0)),
        "OUT_BYTES": float(getattr(flow, "dst2src_bytes", 0.0)),
        "IN_PKTS": float(getattr(flow, "src2dst_packets", 0.0)),
        "OUT_PKTS": float(getattr(flow, "dst2src_packets", 0.0)),
        "TCP_FLAGS": float(_build_tcp_flags(flow, "bidirectional")),
        "CLIENT_TCP_FLAGS": float(_build_tcp_flags(flow, "src2dst")),
        "SERVER_TCP_FLAGS": float(_build_tcp_flags(flow, "dst2src")),
        "SRC_TO_DST_IAT_AVG": float(getattr(flow, "src2dst_mean_piat_ms", 0.0)),
        "DST_TO_SRC_IAT_AVG": float(getattr(flow, "dst2src_mean_piat_ms", 0.0)),
        "LONGEST_FLOW_PKT": float(getattr(flow, "bidirectional_max_ps", 0.0)),
        "SHORTEST_FLOW_PKT": float(getattr(flow, "bidirectional_min_ps", 0.0)),
    }


class LiveCaptureManager:
    def __init__(self, engine: InferenceEngine, webhook: WebhookClient):
        self.engine = engine
        self.webhook = webhook
        self.window_buffer = RollingWindowBuffer(engine, webhook)

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._interface_map: Dict[str, str] = {}
        self._block_lock = threading.Lock()
        self._blocked_ips: Set[str] = set()

        self.running = False
        self.active_interface: Optional[str] = None
        self.flows_captured = 0
        self.attacks_detected = 0
        self.blocked_flows_dropped = 0
        self.last_error: Optional[str] = None

    def sync_blocked_ips(self, ips: List[str]) -> Dict[str, Any]:
        """Update the active firewall blocklist and reset the forecast window on new blocks."""
        with self._block_lock:
            new_set = {ip.strip() for ip in ips if ip and ip.strip()}
            added_new_block = len(new_set - self._blocked_ips) > 0
            self._blocked_ips = new_set

        if added_new_block and hasattr(self.window_buffer, "reset"):
            self.window_buffer.reset()

        return {
            "status": "synced",
            "blockedCount": len(new_set),
            "blockedIps": sorted(new_set),
            "windowReset": added_new_block,
        }

    def get_blocked_ips(self) -> List[str]:
        with self._block_lock:
            return sorted(self._blocked_ips)

    def is_ip_blocked(self, ip: str) -> bool:
        with self._block_lock:
            return ip in self._blocked_ips

    def list_interfaces(self) -> List[str]:
        discovered = _discover_windows_interfaces()
        if not discovered:
            for name in psutil.net_if_addrs().keys():
                try:
                    matched = is_interface(name)
                    if matched:
                        discovered[name] = matched
                except Exception:
                    pass

        if discovered:
            self._interface_map = discovered
            return list(discovered.keys())

        # Fallback if terminal is not running as Administrator
        fallback = list(psutil.net_if_addrs().keys())
        self._interface_map = {name: name for name in fallback}
        return fallback

    def start(self, interface: str) -> Dict[str, Any]:
        if self.running:
            return {"status": "already_running", "interface": self.active_interface}

        if not self._interface_map:
            self.list_interfaces()

        resolved_source = self._interface_map.get(interface, interface)

        self._stop_event.clear()
        self.active_interface = interface
        self.flows_captured = 0
        self.attacks_detected = 0
        self.blocked_flows_dropped = 0
        self.last_error = None
        self.running = True

        self.window_buffer.start()
        self._thread = threading.Thread(
            target=self._capture_loop, args=(resolved_source,), daemon=True
        )
        self._thread.start()
        return {"status": "started", "interface": interface, "resolvedSource": resolved_source}

    def stop(self) -> Dict[str, Any]:
        if not self.running:
            return {"status": "already_stopped"}

        self._stop_event.set()
        self.running = False
        self.window_buffer.stop()
        return {
            "status": "stopped",
            "flowsCaptured": self.flows_captured,
            "attacksDetected": self.attacks_detected,
            "blockedFlowsDropped": self.blocked_flows_dropped,
        }

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "interface": self.active_interface,
            "flowsCaptured": self.flows_captured,
            "attacksDetected": self.attacks_detected,
            "blockedFlowsDropped": self.blocked_flows_dropped,
            "blockedIps": self.get_blocked_ips(),
            "lastError": self.last_error,
            "latestForecast": self.window_buffer.latest_forecast,
        }

    def _capture_loop(self, source: str) -> None:
        try:
            streamer = NFStreamer(
                source=source,
                promiscuous_mode=True,
                idle_timeout=5,
                active_timeout=15,
                statistical_analysis=True,
                n_meters=1,
            )

            for flow in streamer:
                if self._stop_event.is_set():
                    break

                src_ip = str(getattr(flow, "src_ip", "0.0.0.0"))
                dst_ip = str(getattr(flow, "dst_ip", "0.0.0.0"))

                # Ignore pre-firewall packets from already-blocked IPs so forecast stays at 0% (LOW)
                if self.is_ip_blocked(src_ip) or self.is_ip_blocked(dst_ip):
                    self.blocked_flows_dropped += 1
                    continue

                features = extract_netflow_features(flow)
                result = self.engine.predict_flow(features)

                self.flows_captured += 1
                if result["isAttack"]:
                    self.attacks_detected += 1

                self.window_buffer.add_flow(features, result["isAttack"])

                # Send all detected attacks plus every 10th benign flow so the live UI stays responsive
                if result["isAttack"] or (self.flows_captured % 10 == 0):
                    alert_payload = {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "srcIp": src_ip,
                        "dstIp": dst_ip,
                        "srcPort": int(features["L4_SRC_PORT"]),
                        "dstPort": int(features["L4_DST_PORT"]),
                        "protocol": int(features["PROTOCOL"]),
                        "attackCategory": result["attackCategory"],
                        "isAttack": result["isAttack"],
                        "confidence": result["confidence"],
                        "source": "LIVE",
                        "rawFlow": features,
                    }
                    self.webhook.send_alert(alert_payload)

        except Exception as exc:
            self.last_error = str(exc)
            print(f"[Capture] Live capture stopped with error: {exc}")
        finally:
            self.running = False
            self.window_buffer.stop()