import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

import numpy as np

from app.inference import InferenceEngine
from app.webhook_client import WebhookClient


class RollingWindowBuffer:
    def __init__(self, engine: InferenceEngine, webhook: WebhookClient):
        self.engine = engine
        self.webhook = webhook
        self.lookback = engine.lookback
        self.bucket_seconds = engine.bucket_ms / 1000.0

        self._lock = threading.Lock()
        self._history: deque = deque(maxlen=self.lookback)
        self._stop_event = threading.Event()
        self._timer_thread: Optional[threading.Thread] = None

        self.latest_forecast: Optional[Dict[str, Any]] = None
        self._reset_current_bucket()

    def _reset_current_bucket(self):
        self._flow_count = 0
        self._in_bytes = 0.0
        self._out_bytes = 0.0
        self._total_packets = 0.0
        self._dst_ports: Set[int] = set()
        self._duration_sum = 0.0
        self._syn_count = 0
        self._rst_count = 0
        self._iat_sum = 0.0
        self._attack_count = 0

    def reset(self) -> None:
        """Clear accumulated attack windows after an IP is blocked and drop forecast to 0% (LOW)."""
        with self._lock:
            self._history.clear()
            self._reset_current_bucket()
            is_running = (
                self._timer_thread is not None
                and self._timer_thread.is_alive()
                and not self._stop_event.is_set()
            )

        if is_running:
            payload = {
                "windowEndTime": datetime.now(timezone.utc).isoformat(),
                "horizonSeconds": (self.engine.horizon * self.engine.bucket_ms) // 1000,
                "attackProbability": 0.0,
                "riskLevel": "LOW",
                "likelyCategory": "Benign",
                "windowStats": {
                    "flowCount": 0,
                    "totalBytes": 0,
                    "uniqueDstPorts": 0,
                    "synRatio": 0.0,
                    "rstRatio": 0.0,
                    "detectedAnomalies": 0,
                },
                "topDrivers": ["Threat IP blocked — normal traffic baseline restored"],
            }
            self.latest_forecast = payload
            self.webhook.send_forecast(payload)

    def add_flow(self, features: Dict[str, float], is_attack: bool) -> None:
        with self._lock:
            self._flow_count += 1
            self._in_bytes += float(features.get("IN_BYTES", 0.0))
            self._out_bytes += float(features.get("OUT_BYTES", 0.0))
            self._total_packets += float(features.get("IN_PKTS", 0.0)) + float(features.get("OUT_PKTS", 0.0))
            self._dst_ports.add(int(features.get("L4_DST_PORT", 0)))
            self._duration_sum += float(features.get("FLOW_DURATION_MILLISECONDS", 0.0))

            flags = int(features.get("TCP_FLAGS", 0))
            if (flags & 2) > 0:
                self._syn_count += 1
            if (flags & 4) > 0:
                self._rst_count += 1

            self._iat_sum += float(features.get("SRC_TO_DST_IAT_AVG", 0.0))
            if is_attack:
                self._attack_count += 1

    def start(self) -> None:
        with self._lock:
            self._history.clear()
            self._reset_current_bucket()
            self.latest_forecast = None

        self._stop_event.clear()
        self._timer_thread = threading.Thread(target=self._run_loop, daemon=True)
        self._timer_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._timer_thread and self._timer_thread.is_alive():
            self._timer_thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        while not self._stop_event.wait(timeout=self.bucket_seconds):
            self._flush_and_forecast()

    def _flush_and_forecast(self) -> None:
        with self._lock:
            fc = self._flow_count
            mean_dur = (self._duration_sum / fc) if fc > 0 else 0.0
            syn_ratio = (self._syn_count / fc) if fc > 0 else 0.0
            rst_ratio = (self._rst_count / fc) if fc > 0 else 0.0
            mean_iat = (self._iat_sum / fc) if fc > 0 else 0.0
            unique_ports = len(self._dst_ports)

            bucket_vec = np.array(
                [
                    fc,
                    self._in_bytes,
                    self._out_bytes,
                    self._total_packets,
                    unique_ports,
                    mean_dur,
                    syn_ratio,
                    rst_ratio,
                    mean_iat,
                    self._attack_count,
                ],
                dtype=np.float32,
            )

            window_stats = {
                "flowCount": int(fc),
                "totalBytes": int(self._in_bytes + self._out_bytes),
                "uniqueDstPorts": int(unique_ports),
                "synRatio": round(float(syn_ratio), 4),
                "rstRatio": round(float(rst_ratio), 4),
                "detectedAnomalies": int(self._attack_count),
            }

            self._history.append(bucket_vec)
            history_copy = list(self._history)
            self._reset_current_bucket()

        # Zero-pad initial warmup windows until 12 buckets (60s) have accumulated
        if len(history_copy) < self.lookback:
            pad_rows = [np.zeros(10, dtype=np.float32)] * (self.lookback - len(history_copy))
            matrix = np.vstack(pad_rows + history_copy)
        else:
            matrix = np.vstack(history_copy)

        forecast = self.engine.predict_forecast(matrix)
        payload = {
            "windowEndTime": datetime.now(timezone.utc).isoformat(),
            "horizonSeconds": forecast["horizonSeconds"],
            "attackProbability": forecast["attackProbability"],
            "riskLevel": forecast["riskLevel"],
            "likelyCategory": forecast["likelyCategory"],
            "windowStats": window_stats,
            "topDrivers": forecast["topDrivers"],
        }

        self.latest_forecast = payload
        self.webhook.send_forecast(payload)