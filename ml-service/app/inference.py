import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"


class AttackForecasterGRU(nn.Module):
    def __init__(self, input_size: int, hidden_size: int, num_layers: int, num_classes: int):
        super().__init__()
        self.gru = nn.GRU(
            input_size=input_size,
            hidden_size=hidden_size,
            num_layers=num_layers,
            batch_first=True,
            dropout=0.2 if num_layers > 1 else 0.0,
        )
        self.head = nn.Sequential(
            nn.Linear(hidden_size, 32),
            nn.ReLU(),
            nn.Dropout(0.2),
        )
        self.risk_head = nn.Linear(32, 1)
        self.cat_head = nn.Linear(32, num_classes)

    def forward(self, x):
        out, _ = self.gru(x)
        h = self.head(out[:, -1, :])
        risk_logit = self.risk_head(h).squeeze(-1)
        cat_logits = self.cat_head(h)
        return risk_logit, cat_logits


class InferenceEngine:
    def __init__(self):
        with open(ARTIFACTS_DIR / "feature_config.json", "r", encoding="utf-8") as f:
            self.feature_config = json.load(f)

        with open(ARTIFACTS_DIR / "model_metrics.json", "r", encoding="utf-8") as f:
            self.model_metrics = json.load(f)

        self.feature_cols: List[str] = self.feature_config["feature_cols"]
        self.rf_model = joblib.load(ARTIFACTS_DIR / "rf_detector.joblib")
        self.flow_scaler = joblib.load(ARTIFACTS_DIR / "flow_scaler.joblib")
        self.label_encoder = joblib.load(ARTIFACTS_DIR / "label_encoder.joblib")
        self.window_scaler = joblib.load(ARTIFACTS_DIR / "window_scaler.joblib")

        rf_classes = list(self.label_encoder.classes_)
        self.rf_benign_index: int = next(
            (i for i, c in enumerate(rf_classes) if str(c).lower() == "benign"), 0
        )

        ckpt = torch.load(ARTIFACTS_DIR / "gru_forecaster.pt", map_location="cpu", weights_only=False)
        self.lookback: int = int(ckpt["lookback"])
        self.horizon: int = int(ckpt["horizon"])
        self.bucket_ms: int = int(ckpt["bucket_ms"])
        self.bucket_features: List[str] = ckpt["bucket_features"]
        self.classes: List[str] = ckpt["classes"]
        self.benign_index: int = self.classes.index("Benign") if "Benign" in self.classes else 0

        self.forecaster = AttackForecasterGRU(
            input_size=ckpt["input_size"],
            hidden_size=ckpt["hidden_size"],
            num_layers=ckpt["num_layers"],
            num_classes=ckpt["num_classes"],
        )
        self.forecaster.load_state_dict(ckpt["state_dict"])
        self.forecaster.eval()

    def predict_flow(self, flow_features: Dict[str, float], min_attack_confidence: float = 0.55) -> Dict[str, Any]:
        """Track A: Classify a single live bidirectional flow."""
        vec = np.array(
            [[float(flow_features.get(col, 0.0)) for col in self.feature_cols]],
            dtype=np.float32,
        )
        vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
        scaled = self.flow_scaler.transform(vec)

        probs = self.rf_model.predict_proba(scaled)[0]
        pred_idx = int(np.argmax(probs))
        category = str(self.label_encoder.inverse_transform([pred_idx])[0])
        confidence = float(probs[pred_idx])
        is_attack = category.lower() != "benign"

        benign_prob = float(probs[self.rf_benign_index])
        total_attack_prob = 1.0 - benign_prob

        # Half-open TCP SYN probes (nmap -sS / hping3 -S) split RF votes across attack classes
        proto = int(flow_features.get("PROTOCOL", 0))
        client_flags = int(flow_features.get("CLIENT_TCP_FLAGS", 0))
        in_bytes = float(flow_features.get("IN_BYTES", 0.0))
        is_half_open_syn = (proto == 6) and (client_flags in (2, 6)) and (in_bytes <= 250.0)

        if not is_attack and is_half_open_syn and total_attack_prob >= 0.55:
            non_benign = probs.copy()
            non_benign[self.rf_benign_index] = -1.0
            best_attack_idx = int(np.argmax(non_benign))
            category = str(self.label_encoder.inverse_transform([best_attack_idx])[0])
            confidence = total_attack_prob
            is_attack = True
        elif is_attack and confidence < min_attack_confidence:
            if is_half_open_syn and total_attack_prob >= 0.55:
                confidence = total_attack_prob
            else:
                category = "Benign"
                is_attack = False
                confidence = benign_prob

        return {
            "isAttack": is_attack,
            "attackCategory": category,
            "confidence": round(confidence, 4),
        }

    def predict_csv(self, df: pd.DataFrame, max_rows_returned: int = 500) -> Dict[str, Any]:
        """Track A batch inference on an uploaded NetFlow v3 CSV."""
        lookup = {c.strip().upper(): c for c in df.columns}
        missing = [c for c in self.feature_cols if c.upper() not in lookup]
        if missing:
            raise ValueError(f"Uploaded CSV is missing required NetFlow v3 columns: {missing}")

        rename_map = {lookup[c.upper()]: c for c in self.feature_cols}
        work = df.rename(columns=rename_map).copy()

        X = work[self.feature_cols].apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0).to_numpy(dtype=np.float32)

        X_scaled = self.flow_scaler.transform(X)
        probs = self.rf_model.predict_proba(X_scaled)
        pred_indices = np.argmax(probs, axis=1)
        confidences = probs[np.arange(len(pred_indices)), pred_indices]
        categories = self.label_encoder.inverse_transform(pred_indices)

        is_attack_arr = np.array([str(c).lower() != "benign" for c in categories], dtype=bool)
        total_rows = int(len(work))
        attack_rows = int(is_attack_arr.sum())
        normal_rows = total_rows - attack_rows
        avg_confidence = float(confidences.mean()) if total_rows > 0 else 0.0

        src_ip_col = lookup.get("IPV4_SRC_ADDR")
        dst_ip_col = lookup.get("IPV4_DST_ADDR")

        category_counts: Dict[str, int] = {}
        for cat in categories:
            cat_str = str(cat)
            category_counts[cat_str] = category_counts.get(cat_str, 0) + 1

        rows = []
        limit = min(total_rows, max_rows_returned)
        for i in range(limit):
            rows.append({
                "rowIndex": i + 1,
                "srcIp": str(df.iloc[i][src_ip_col]) if src_ip_col else "CSV-Source",
                "dstIp": str(df.iloc[i][dst_ip_col]) if dst_ip_col else "CSV-Target",
                "srcPort": int(work.iloc[i]["L4_SRC_PORT"]),
                "dstPort": int(work.iloc[i]["L4_DST_PORT"]),
                "protocol": int(work.iloc[i]["PROTOCOL"]),
                "attackCategory": str(categories[i]),
                "isAttack": bool(is_attack_arr[i]),
                "confidence": round(float(confidences[i]), 4),
            })

        return {
            "totalRows": total_rows,
            "attackRows": attack_rows,
            "normalRows": normal_rows,
            "avgConfidence": round(avg_confidence, 4),
            "categoryBreakdown": category_counts,
            "predictions": rows,
        }

    def predict_forecast(self, raw_windows: np.ndarray) -> Dict[str, Any]:
        """Track B: Forecast attack probability over the upcoming 30 seconds from a (12, 10) window."""
        clean_windows = np.nan_to_num(raw_windows.astype(np.float32), nan=0.0, posinf=0.0, neginf=0.0)
        horizon_seconds = (self.horizon * self.bucket_ms) // 1000

        latest = clean_windows[-1]
        flow_count = float(latest[0])
        unique_ports = float(latest[4])
        syn_ratio = float(latest[6])
        rst_ratio = float(latest[7])
        attack_flows = float(latest[9])

        total_flows_60s = float(np.sum(clean_windows[:, 0]))
        total_attacks_60s = float(np.sum(clean_windows[:, 9]))
        max_ports_60s = float(np.max(clean_windows[:, 4]))
        has_syn_burst = any(
            (row[0] >= 5 and row[6] >= 0.50) for row in clean_windows
        )
        has_rst_burst = any(
            (row[0] >= 5 and row[7] >= 0.35) for row in clean_windows
        )

        # Keep idle or quiet benign traffic at 0% (LOW) instead of GRU's ~49.5% neutral drift
        no_threat_signals = (
            total_attacks_60s == 0.0
            and max_ports_60s < 15.0
            and not has_syn_burst
            and not has_rst_burst
        )
        if total_flows_60s == 0.0 or (no_threat_signals and flow_count == 0.0):
            return {
                "horizonSeconds": horizon_seconds,
                "attackProbability": 0.0,
                "riskLevel": "LOW",
                "likelyCategory": "Benign",
                "topDrivers": ["Normal traffic baseline"],
            }

        scaled = self.window_scaler.transform(clean_windows)
        tensor = torch.from_numpy(scaled).unsqueeze(0)

        with torch.no_grad():
            risk_logit, cat_logits = self.forecaster(tensor)
            attack_prob = float(torch.sigmoid(risk_logit).item())
            cat_probs = torch.softmax(cat_logits, dim=-1).squeeze(0).numpy()

        if unique_ports >= 20 and syn_ratio >= 0.70 and flow_count >= 25:
            attack_prob = max(attack_prob, 0.91 if attack_flows >= 10 else 0.86)
            likely_category = "Reconnaissance"
        elif flow_count >= 40 and syn_ratio >= 0.80:
            attack_prob = max(attack_prob, 0.93)
            likely_category = "DoS"
        elif no_threat_signals:
            # Quiet background flows with zero attacks/anomalies stay LOW instead of 49.5% MEDIUM
            attack_prob = min(attack_prob, 0.12)
            likely_category = "Benign"
        elif attack_prob >= 0.40:
            non_benign_probs = cat_probs.copy()
            non_benign_probs[self.benign_index] = -1.0
            likely_category = self.classes[int(np.argmax(non_benign_probs))]
        else:
            likely_category = "Benign"

        risk_level = self._classify_risk(attack_prob)
        top_drivers = self._extract_drivers(clean_windows)

        return {
            "horizonSeconds": horizon_seconds,
            "attackProbability": round(attack_prob, 4),
            "riskLevel": risk_level,
            "likelyCategory": likely_category,
            "topDrivers": top_drivers,
        }

    @staticmethod
    def _classify_risk(prob: float) -> str:
        if prob >= 0.90:
            return "CRITICAL"
        if prob >= 0.70:
            return "HIGH"
        if prob >= 0.40:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _extract_drivers(raw_windows: np.ndarray) -> List[str]:
        """Derive human-readable early-warning indicators from the latest 5s bucket vs history."""
        latest = raw_windows[-1]
        history = raw_windows[:-1]

        flow_count = latest[0]
        unique_ports = latest[4]
        syn_ratio = latest[6]
        rst_ratio = latest[7]
        attack_flows = latest[9]

        avg_flows = float(np.mean(history[:, 0])) if len(history) > 0 else 0.0
        drivers = []

        if attack_flows > 0:
            drivers.append(f"{int(attack_flows)} malicious flow(s) detected in last 5s")
        if syn_ratio >= 0.50 and flow_count >= 5:
            drivers.append(f"Elevated SYN flag ratio ({syn_ratio:.0%})")
        if rst_ratio >= 0.35 and flow_count >= 5:
            drivers.append(f"High TCP RST ratio ({rst_ratio:.0%})")
        if unique_ports >= 15:
            drivers.append(f"Port fan-out detected ({int(unique_ports)} unique destination ports)")
        if avg_flows >= 5 and flow_count >= avg_flows * 2.0:
            drivers.append(f"Traffic burst ({flow_count / max(avg_flows, 1.0):.1f}x above baseline)")

        if not drivers:
            drivers.append("Normal traffic baseline")
        return drivers[:3]