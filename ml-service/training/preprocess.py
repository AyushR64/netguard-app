import json
from pathlib import Path
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_CSV = BASE_DIR / "data" / "NF-UNSW-NB15-v3.csv"
OUT_DIR = BASE_DIR / "data" / "processed"
ARTIFACTS_DIR = BASE_DIR / "artifacts"

OUT_DIR.mkdir(parents=True, exist_ok=True)
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

# 15 NetFlow v3 features that align directly with live NFStream capture
FEATURE_COLS = [
    "PROTOCOL",
    "L4_SRC_PORT",
    "L4_DST_PORT",
    "FLOW_DURATION_MILLISECONDS",
    "IN_BYTES",
    "OUT_BYTES",
    "IN_PKTS",
    "OUT_PKTS",
    "TCP_FLAGS",
    "CLIENT_TCP_FLAGS",
    "SERVER_TCP_FLAGS",
    "SRC_TO_DST_IAT_AVG",
    "DST_TO_SRC_IAT_AVG",
    "LONGEST_FLOW_PKT",
    "SHORTEST_FLOW_PKT",
]

META_COLS = ["FLOW_START_MILLISECONDS", "Label", "Attack"]
REQUIRED_COLS = FEATURE_COLS + META_COLS


def resolve_columns(csv_path: Path) -> dict:
    """Match required columns case-insensitively against the actual CSV header."""
    header = list(pd.read_csv(csv_path, nrows=0).columns)
    lookup = {col.strip().upper(): col for col in header}

    resolved = {}
    missing = []
    for col in REQUIRED_COLS:
        key = col.upper()
        if key in lookup:
            resolved[lookup[key]] = col
        else:
            missing.append(col)

    if missing:
        raise ValueError(f"Missing expected columns in CSV: {missing}")
    return resolved


def main():
    if not INPUT_CSV.exists():
        raise FileNotFoundError(f"Dataset not found at: {INPUT_CSV}")

    col_map = resolve_columns(INPUT_CSV)
    usecols = list(col_map.keys())
    chunks = []
    total_read = 0

    print(f"Reading {INPUT_CSV.name} in chunks...")
    for idx, chunk in enumerate(pd.read_csv(INPUT_CSV, usecols=usecols, chunksize=100_000, low_memory=False), start=1):
        chunk = chunk.rename(columns=col_map)
        total_read += len(chunk)

        # Convert numeric columns safely and strip infinities
        for col in FEATURE_COLS:
            chunk[col] = pd.to_numeric(chunk[col], errors="coerce")

        chunk["FLOW_START_MILLISECONDS"] = pd.to_numeric(chunk["FLOW_START_MILLISECONDS"], errors="coerce")
        chunk["Label"] = pd.to_numeric(chunk["Label"], errors="coerce")
        chunk["Attack"] = chunk["Attack"].astype(str).str.strip()

        chunk.replace([np.inf, -np.inf], np.nan, inplace=True)
        chunk.dropna(inplace=True)

        # Downcast to keep RAM usage low
        for col in FEATURE_COLS:
            chunk[col] = chunk[col].astype(np.float32)
        chunk["FLOW_START_MILLISECONDS"] = chunk["FLOW_START_MILLISECONDS"].astype(np.int64)
        chunk["Label"] = chunk["Label"].astype(np.int8)

        chunks.append(chunk)
        if idx % 5 == 0:
            print(f"  Processed {total_read:,} rows...")

    df = pd.concat(chunks, ignore_index=True)
    del chunks
    print(f"Clean rows retained: {len(df):,} (out of {total_read:,})")

    # Chronological sort (critical for time-series attack forecasting)
    print("Sorting chronologically by FLOW_START_MILLISECONDS...")
    df.sort_values("FLOW_START_MILLISECONDS", ascending=True, inplace=True, kind="mergesort")
    df.reset_index(drop=True, inplace=True)

    n = len(df)
    train_end = int(n * 0.70)
    val_end = int(n * 0.85)

    train_df = df.iloc[:train_end]
    val_df = df.iloc[train_end:val_end]
    test_df = df.iloc[val_end:]

    print(f"Saving chronological splits -> Train: {len(train_df):,}, Val: {len(val_df):,}, Test: {len(test_df):,}")
    train_df.to_pickle(OUT_DIR / "train.pkl")
    val_df.to_pickle(OUT_DIR / "val.pkl")
    test_df.to_pickle(OUT_DIR / "test.pkl")

    # Save a small mixed CSV (50 normal + 50 attack) for testing the CSV Upload feature later
    benign_sample = test_df[test_df["Label"] == 0].head(50)
    attack_sample = test_df[test_df["Label"] == 1].head(50)
    sample_df = pd.concat([benign_sample, attack_sample], ignore_index=True)
    sample_df.to_csv(OUT_DIR / "sample_test_upload.csv", index=False)

    # Save single source of truth for feature order
    config = {
        "feature_cols": FEATURE_COLS,
        "timestamp_col": "FLOW_START_MILLISECONDS",
        "label_col": "Label",
        "attack_col": "Attack",
        "attack_classes": sorted(df["Attack"].unique().tolist()),
    }
    with open(ARTIFACTS_DIR / "feature_config.json", "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)

    print("\nAttack distribution across full dataset:")
    print(df["Attack"].value_counts())
    print("\nPreprocessing complete! Files saved in data/processed/ and artifacts/feature_config.json")


if __name__ == "__main__":
    main()