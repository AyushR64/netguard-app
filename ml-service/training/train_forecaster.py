import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, TensorDataset

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "processed"
ARTIFACTS_DIR = BASE_DIR / "artifacts"

BUCKET_MS = 5000       # 5-second aggregation buckets
LOOKBACK = 12          # 12 buckets = 60 seconds of traffic history
HORIZON = 6            # 6 buckets = 30 seconds forecast horizon
MAX_SPAN_BUCKETS = 120 # Skip sliding windows that bridge multi-day capture gaps
EPOCHS = 20
BATCH_SIZE = 64
LR = 1e-3

BUCKET_FEATURES = [
    "flow_count",
    "total_in_bytes",
    "total_out_bytes",
    "total_packets",
    "unique_dst_ports",
    "mean_duration",
    "syn_ratio",
    "rst_ratio",
    "mean_iat",
    "attack_flow_count",
]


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


def build_buckets(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate chronological flows into 5-second feature buckets."""
    work = df[
        [
            "FLOW_START_MILLISECONDS",
            "IN_BYTES",
            "OUT_BYTES",
            "IN_PKTS",
            "OUT_PKTS",
            "L4_DST_PORT",
            "FLOW_DURATION_MILLISECONDS",
            "TCP_FLAGS",
            "SRC_TO_DST_IAT_AVG",
            "Label",
            "Attack",
        ]
    ].copy()

    work["bucket_id"] = work["FLOW_START_MILLISECONDS"] // BUCKET_MS
    work["total_packets"] = work["IN_PKTS"] + work["OUT_PKTS"]

    flags_int = work["TCP_FLAGS"].fillna(0).astype(np.int32)
    work["is_syn"] = ((flags_int & 2) > 0).astype(np.float32)
    work["is_rst"] = ((flags_int & 4) > 0).astype(np.float32)

    buckets = work.groupby("bucket_id", sort=True).agg(
        flow_count=("Label", "size"),
        total_in_bytes=("IN_BYTES", "sum"),
        total_out_bytes=("OUT_BYTES", "sum"),
        total_packets=("total_packets", "sum"),
        unique_dst_ports=("L4_DST_PORT", "nunique"),
        mean_duration=("FLOW_DURATION_MILLISECONDS", "mean"),
        syn_ratio=("is_syn", "mean"),
        rst_ratio=("is_rst", "mean"),
        mean_iat=("SRC_TO_DST_IAT_AVG", "mean"),
        attack_flow_count=("Label", "sum"),
    )

    # Identify the dominant attack category inside each bucket (vectorized)
    attacks_only = work[work["Label"] == 1]
    if len(attacks_only) > 0:
        dom_attack = (
            attacks_only.groupby(["bucket_id", "Attack"])
            .size()
            .reset_index(name="cnt")
            .sort_values(["bucket_id", "cnt"], ascending=[True, False])
            .drop_duplicates("bucket_id")
            .set_index("bucket_id")["Attack"]
        )
        buckets["dominant_attack"] = buckets.index.map(dom_attack).fillna("Benign")
    else:
        buckets["dominant_attack"] = "Benign"

    return buckets.reset_index()


def create_sequences(buckets: pd.DataFrame, scaler: StandardScaler, label_encoder):
    """Build (N, LOOKBACK, 10) sliding windows predicting attacks in the next HORIZON buckets."""
    feat_scaled = scaler.transform(buckets[BUCKET_FEATURES].to_numpy(dtype=np.float32))
    bucket_ids = buckets["bucket_id"].to_numpy()
    attack_counts = buckets["attack_flow_count"].to_numpy()
    dom_attacks = buckets["dominant_attack"].to_numpy()
    benign_id = int(label_encoder.transform(["Benign"])[0])
    encoded_attacks = label_encoder.transform(dom_attacks)

    X_seq, y_bin, y_cat = [], [], []
    total = len(buckets)

    for i in range(total - LOOKBACK - HORIZON + 1):
        # Skip windows spanning multi-day capture gaps
        if (bucket_ids[i + LOOKBACK + HORIZON - 1] - bucket_ids[i]) > MAX_SPAN_BUCKETS:
            continue

        X_seq.append(feat_scaled[i : i + LOOKBACK])

        future_counts = attack_counts[i + LOOKBACK : i + LOOKBACK + HORIZON]
        future_cats = encoded_attacks[i + LOOKBACK : i + LOOKBACK + HORIZON]

        if future_counts.sum() > 0:
            y_bin.append(1.0)
            non_benign = future_cats[future_cats != benign_id]
            if len(non_benign) > 0:
                vals, counts = np.unique(non_benign, return_counts=True)
                y_cat.append(int(vals[np.argmax(counts)]))
            else:
                y_cat.append(benign_id)
        else:
            y_bin.append(0.0)
            y_cat.append(benign_id)

    return (
        np.asarray(X_seq, dtype=np.float32),
        np.asarray(y_bin, dtype=np.float32),
        np.asarray(y_cat, dtype=np.int64),
    )


def main():
    torch.manual_seed(42)
    np.random.seed(42)

    label_encoder = joblib.load(ARTIFACTS_DIR / "label_encoder.joblib")
    num_classes = len(label_encoder.classes_)

    print("Building 5-second time buckets for Train / Val / Test...")
    train_buckets = build_buckets(pd.read_pickle(DATA_DIR / "train.pkl"))
    val_buckets = build_buckets(pd.read_pickle(DATA_DIR / "val.pkl"))
    test_buckets = build_buckets(pd.read_pickle(DATA_DIR / "test.pkl"))

    print(
        f"Buckets created -> Train: {len(train_buckets):,}, "
        f"Val: {len(val_buckets):,}, Test: {len(test_buckets):,}"
    )

    window_scaler = StandardScaler()
    window_scaler.fit(train_buckets[BUCKET_FEATURES].to_numpy(dtype=np.float32))
    joblib.dump(window_scaler, ARTIFACTS_DIR / "window_scaler.joblib")

    X_train, y_train_bin, y_train_cat = create_sequences(train_buckets, window_scaler, label_encoder)
    X_val, y_val_bin, y_val_cat = create_sequences(val_buckets, window_scaler, label_encoder)
    X_test, y_test_bin, y_test_cat = create_sequences(test_buckets, window_scaler, label_encoder)

    print(
        f"Sliding windows (12x10) -> Train: {len(X_train):,} (pos rate {y_train_bin.mean():.2%}), "
        f"Val: {len(X_val):,}, Test: {len(X_test):,}"
    )

    train_loader = DataLoader(
        TensorDataset(
            torch.from_numpy(X_train),
            torch.from_numpy(y_train_bin),
            torch.from_numpy(y_train_cat),
        ),
        batch_size=BATCH_SIZE,
        shuffle=True,
    )

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = AttackForecasterGRU(
        input_size=len(BUCKET_FEATURES),
        hidden_size=64,
        num_layers=2,
        num_classes=num_classes,
    ).to(device)

    pos_count = float(y_train_bin.sum())
    neg_count = float(len(y_train_bin) - pos_count)
    pos_weight = torch.tensor([neg_count / max(pos_count, 1.0)], dtype=torch.float32, device=device)

    bce_loss_fn = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    ce_loss_fn = nn.CrossEntropyLoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=LR)

    X_val_t = torch.from_numpy(X_val).to(device)
    best_val_f1 = -1.0
    best_state = None

    print(f"\nTraining 2-layer GRU Forecaster on {device} for {EPOCHS} epochs...")
    for epoch in range(1, EPOCHS + 1):
        model.train()
        total_loss = 0.0
        for bx, by_bin, by_cat in train_loader:
            bx, by_bin, by_cat = bx.to(device), by_bin.to(device), by_cat.to(device)
            optimizer.zero_grad()
            risk_logit, cat_logits = model(bx)
            loss = bce_loss_fn(risk_logit, by_bin) + 0.3 * ce_loss_fn(cat_logits, by_cat)
            loss.backward()
            optimizer.step()
            total_loss += loss.item() * len(bx)

        model.eval()
        with torch.no_grad():
            val_logits, _ = model(X_val_t)
            val_probs = torch.sigmoid(val_logits).cpu().numpy()
            val_preds = (val_probs >= 0.5).astype(np.int32)
            val_f1 = f1_score(y_val_bin, val_preds, zero_division=0)

        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

        if epoch % 5 == 0 or epoch == 1:
            avg_loss = total_loss / max(len(X_train), 1)
            print(f"  Epoch {epoch:02d}/{EPOCHS} | Train Loss: {avg_loss:.4f} | Val F1: {val_f1:.4f}")

    # Load best validation weights and evaluate on chronological Test split
    model.load_state_dict(best_state)
    model.eval()
    with torch.no_grad():
        test_logits, _ = model(torch.from_numpy(X_test).to(device))
        test_probs = torch.sigmoid(test_logits).cpu().numpy()
        test_preds = (test_probs >= 0.5).astype(np.int32)

    acc = float(accuracy_score(y_test_bin, test_preds))
    prec = float(precision_score(y_test_bin, test_preds, zero_division=0))
    rec = float(recall_score(y_test_bin, test_preds, zero_division=0))
    f1 = float(f1_score(y_test_bin, test_preds, zero_division=0))
    try:
        auc = float(roc_auc_score(y_test_bin, test_probs))
    except ValueError:
        auc = 0.0

    print(
        f"\nGRU Forecaster Test Results -> Accuracy: {acc:.4f} | Precision: {prec:.4f} | "
        f"Recall: {rec:.4f} | F1: {f1:.4f} | ROC-AUC: {auc:.4f}"
    )

    checkpoint = {
        "state_dict": best_state,
        "input_size": len(BUCKET_FEATURES),
        "hidden_size": 64,
        "num_layers": 2,
        "num_classes": num_classes,
        "lookback": LOOKBACK,
        "horizon": HORIZON,
        "bucket_ms": BUCKET_MS,
        "bucket_features": BUCKET_FEATURES,
        "classes": label_encoder.classes_.tolist(),
    }
    torch.save(checkpoint, ARTIFACTS_DIR / "gru_forecaster.pt")

    # Append forecasting metrics to model_metrics.json
    metrics_path = ARTIFACTS_DIR / "model_metrics.json"
    metrics_list = []
    if metrics_path.exists():
        with open(metrics_path, "r", encoding="utf-8") as f:
            metrics_list = json.load(f)

    metrics_list = [m for m in metrics_list if m.get("modelName") != "GRU Forecaster"]
    metrics_list.append({
        "modelName": "GRU Forecaster",
        "taskType": "FORECASTING",
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1Score": round(f1, 4),
        "rocAuc": round(auc, 4),
        "trainedAt": datetime.now(timezone.utc).isoformat(),
    })

    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics_list, f, indent=2)

    print("Track B complete! Saved gru_forecaster.pt, window_scaler.joblib, and updated model_metrics.json")


if __name__ == "__main__":
    main()