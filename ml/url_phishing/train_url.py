"""Train, evaluate, and export the Phishing URL Detection model (PhiUSIIL)."""

from __future__ import annotations

import json
import pathlib
import sys
import time

import numpy as np
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from features import FEATURE_NAMES, extract_url_features
from ml.common.ml_core import (
    CompactMlpClassifier,
    DenseScaler,
    LogisticRegressionL2,
    compute_binary_metrics,
    stratified_split_indices,
)


def main() -> None:
    csv_path = ROOT / "ml" / "datasets" / "raw" / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
    out_dir = ROOT / "ml" / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    java_res_dir = ROOT / "aosp-framework" / "services" / "core" / "resources" / "aegis_models"
    java_res_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading {csv_path} ...")
    df = pd.read_csv(csv_path, usecols=["URL", "label"]).dropna()
    df["URL"] = df["URL"].astype(str).str.strip()
    df = df.drop_duplicates(subset=["URL"]).reset_index(drop=True)

    # In PhiUSIIL: label==0 is phishing, label==1 is legitimate.
    # Risk target: 1 = phishing, 0 = legitimate.
    y = (df["label"].astype(int) == 0).astype(int).to_numpy()
    print(f"Deduplicated samples: {len(df)} (phishing={int(y.sum())}, legitimate={int((1 - y).sum())})")

    t0 = time.perf_counter()
    X = np.array([extract_url_features(u) for u in df["URL"]], dtype=np.float64)
    print(f"Feature extraction completed in {time.perf_counter() - t0:.2f}s, shape={X.shape}")

    train_idx, test_idx = stratified_split_indices(y, test_size=0.20, seed=42)
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    scaler = DenseScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    lr = LogisticRegressionL2(c_reg=1.0, max_iter=500)
    lr.fit(X_train_s, y_train)
    lr_prob = lr.predict_proba(X_test_s)
    lr_metrics = compute_binary_metrics("LogisticRegression (Lexical URL)", y_test, lr_prob)

    mlp = CompactMlpClassifier(hidden_dims=(32, 16), lr=2e-3, l2=1e-4, batch_size=512, max_epochs=35, seed=42)
    mlp.fit(X_train_s, y_train)
    mlp_prob = mlp.predict_proba(X_test_s)
    mlp_metrics = compute_binary_metrics("MLP (23->32->16->1 Lexical URL)", y_test, mlp_prob)

    print("\n=== URL Phishing Detection Evaluation ===")
    print(json.dumps({"baseline_lr": lr_metrics, "selected_mlp": mlp_metrics}, indent=2))

    export_bundle = {
        "schema_version": 1,
        "task": "url_phishing",
        "dataset": "UCI PhiUSIIL Phishing URL Dataset (ID 967, lexical-only features)",
        "model_type": "mlp_relu_sigmoid",
        "feature_names": FEATURE_NAMES,
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),
        "layers": [
            {
                "weights": mlp.coefs_[i].tolist(),
                "biases": mlp.intercepts_[i].tolist(),
                "activation": "relu" if i < len(mlp.coefs_) - 1 else "sigmoid",
            }
            for i in range(len(mlp.coefs_))
        ],
        "linear_explainer_weights": lr.coef_.tolist(),
        "linear_explainer_intercept": float(lr.intercept_),
        "metrics": {
            "selected_model": mlp_metrics,
            "baseline_logistic_regression": lr_metrics,
            "train_samples": int(len(y_train)),
            "test_samples": int(len(y_test)),
        },
    }

    for dest in (out_dir / "url_phishing_model.json", java_res_dir / "url_phishing_model.json"):
        dest.write_text(json.dumps(export_bundle, indent=2), encoding="utf-8")
        print(f"Exported model bundle to {dest} ({dest.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
