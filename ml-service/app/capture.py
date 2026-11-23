import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import psutil
from nfstream import NFStreamer

from app.inference import InferenceEngine
from app.webhook_client import WebhookClient
from app.window_buffer import RollingWindowBuffer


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
        self.running = False
        self.active_interface: Optional[str] = None
        self.flows_captured = 0
        self.attacks_detected = 0
        self.last_error: Optional[str] = None

    @staticmethod
    def list_interfaces() -> List[str]:
        return list(psutil.net_if_addrs().keys())

    def start(self, interface: str) -> Dict[str, Any]:
        if self.running:
            return {"status": "already_running", "interface": self.active_interface}

        self._stop_event.clear()
        self.active_interface = interface
        self.flows_captured = 0
        self.attacks_detected = 0
        self.last_error = None
        self.running = True

        self.window_buffer.start()
        self._thread = threading.Thread(target=self._capture_loop, args=(interface,), daemon=True)
        self._thread.start()
        return {"status": "started", "interface": interface}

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
        }

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "interface": self.active_interface,
            "flowsCaptured": self.flows_captured,
            "attacksDetected": self.attacks_detected,
            "lastError": self.last_error,
            "latestForecast": self.window_buffer.latest_forecast,
        }

    def _capture_loop(self, interface: str) -> None:
        try:
            streamer = NFStreamer(
                source=interface,
                promiscuous_mode=True,
                idle_timeout=5,
                active_timeout=15,
                statistical_analysis=True,
            )

            for flow in streamer:
                if self._stop_event.is_set():
                    break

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
                        "srcIp": str(getattr(flow, "src_ip", "0.0.0.0")),
                        "dstIp": str(getattr(flow, "dst_ip", "0.0.0.0")),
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