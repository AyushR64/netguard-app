import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "processed"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

BENIGN_SAMPLE_CAP = 150_000
RANDOM_STATE = 42


def main():
    with open(ARTIFACTS_DIR / "feature_config.json", "r", encoding="utf-8") as f:
        config = json.load(f)

    feature_cols = config["feature_cols"]
    all_classes = config["attack_classes"]

    print("Loading train and test splits...")
    train_df = pd.read_pickle(DATA_DIR / "train.pkl")
    test_df = pd.read_pickle(DATA_DIR / "test.pkl")

    # Fit LabelEncoder on all dataset classes so rare classes never fail encoding
    label_encoder = LabelEncoder()
    label_encoder.fit(all_classes)

    # Keep all attack flows in train and downsample Benign to balance classes & speed up CPU training
    attack_train = train_df[train_df["Label"] == 1]
    benign_train = train_df[train_df["Label"] == 0]
    benign_sampled = benign_train.sample(
        n=min(len(benign_train), BENIGN_SAMPLE_CAP),
        random_state=RANDOM_STATE,
    )
    balanced_train = pd.concat([attack_train, benign_sampled], ignore_index=True)
    balanced_train = balanced_train.sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)

    print(
        f"Training subset -> Attacks: {len(attack_train):,}, "
        f"Sampled Benign: {len(benign_sampled):,}, Total: {len(balanced_train):,}"
    )

    X_train = balanced_train[feature_cols].to_numpy(dtype=np.float32)
    y_train = label_encoder.transform(balanced_train["Attack"])

    X_test = test_df[feature_cols].to_numpy(dtype=np.float32)
    y_test = label_encoder.transform(test_df["Attack"])
    y_test_bin = test_df["Label"].to_numpy(dtype=np.int8)
    benign_class_id = int(label_encoder.transform(["Benign"])[0])

    del train_df, balanced_train, attack_train, benign_train, benign_sampled

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "MLP Neural Network": MLPClassifier(
            hidden_layer_sizes=(64, 32),
            max_iter=25,
            early_stopping=True,
            batch_size=512,
            random_state=RANDOM_STATE,
        ),
    }

    metrics_list = []
    trained_models = {}
    trained_at = datetime.now(timezone.utc).isoformat()

    for name, model in models.items():
        print(f"\nTraining {name}...")
        model.fit(X_train_scaled, y_train)
        preds = model.predict(X_test_scaled)

        acc = float(accuracy_score(y_test, preds))
        prec = float(precision_score(y_test, preds, average="weighted", zero_division=0))
        rec = float(recall_score(y_test, preds, average="weighted", zero_division=0))
        f1 = float(f1_score(y_test, preds, average="weighted", zero_division=0))

        # Binary attack detection recall (how many real attacks were caught as non-Benign)
        pred_bin = (preds != benign_class_id).astype(np.int8)
        attack_recall = float(recall_score(y_test_bin, pred_bin, zero_division=0))

        print(
            f"  {name} -> Accuracy: {acc:.4f} | Weighted F1: {f1:.4f} | "
            f"Attack Detection Recall: {attack_recall:.4f}"
        )

        metrics_list.append({
            "modelName": name,
            "taskType": "DETECTION",
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1Score": round(f1, 4),
            "attackRecall": round(attack_recall, 4),
            "trainedAt": trained_at,
        })
        trained_models[name] = model

    # Save Random Forest (compressed for smaller disk size & fast loading) + preprocessors
    joblib.dump(trained_models["Random Forest"], ARTIFACTS_DIR / "rf_detector.joblib", compress=3)
    joblib.dump(scaler, ARTIFACTS_DIR / "flow_scaler.joblib")
    joblib.dump(label_encoder, ARTIFACTS_DIR / "label_encoder.joblib")

    with open(ARTIFACTS_DIR / "model_metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics_list, f, indent=2)

    print("\nTrack A complete! Saved rf_detector.joblib, flow_scaler.joblib, label_encoder.joblib, and model_metrics.json")


if __name__ == "__main__":
    main()