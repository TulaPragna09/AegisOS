"""Train, evaluate, and export the Android Application Risk Analysis model (NATICUSdroid)."""

from __future__ import annotations

import json
import pathlib
import sys

import numpy as np
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ml.common.ml_core import (
    CompactMlpClassifier,
    LogisticRegressionL2,
    compute_binary_metrics,
    stratified_split_indices,
)


def main() -> None:
    csv_path = ROOT / "ml" / "datasets" / "raw" / "naticusdroid" / "naticusdroid_permissions.csv"
    out_dir = ROOT / "ml" / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    java_res_dir = ROOT / "aosp-framework" / "services" / "core" / "resources" / "aegis_models"
    java_res_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(csv_path)
    feature_cols = [c for c in df.columns if c != "Result"]
    X = df[feature_cols].to_numpy(dtype=np.float64)
    y = df["Result"].astype(int).to_numpy()

    unique_rows = len(df.drop_duplicates())
    print(
        f"NATICUSdroid samples: {len(df)} (unique rows={unique_rows}, "
        f"malware={int(y.sum())}, benign={int((1 - y).sum())}, features={len(feature_cols)})"
    )

    train_idx, test_idx = stratified_split_indices(y, test_size=0.20, seed=42)
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    lr = LogisticRegressionL2(c_reg=2.0, max_iter=500)
    lr.fit(X_train, y_train)
    lr_prob = lr.predict_proba(X_test)
    lr_metrics = compute_binary_metrics("LogisticRegression (App Permissions)", y_test, lr_prob)

    mlp = CompactMlpClassifier(hidden_dims=(32, 16), lr=2e-3, l2=1e-4, batch_size=256, max_epochs=50, seed=42)
    mlp.fit(X_train, y_train)
    mlp_prob = mlp.predict_proba(X_test)
    mlp_metrics = compute_binary_metrics("MLP (86->32->16->1 App Permissions)", y_test, mlp_prob)

    print("\n=== Android App Risk Evaluation ===")
    print(json.dumps({"baseline_lr": lr_metrics, "selected_mlp": mlp_metrics}, indent=2))

    export_bundle = {
        "schema_version": 1,
        "task": "app_risk",
        "dataset": "UCI NATICUSdroid Android Permissions (ID 722)",
        "model_type": "mlp_relu_sigmoid",
        "feature_names": feature_cols,
        "scaler_mean": [0.0] * len(feature_cols),
        "scaler_scale": [1.0] * len(feature_cols),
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

    for dest in (out_dir / "app_risk_model.json", java_res_dir / "app_risk_model.json"):
        dest.write_text(json.dumps(export_bundle, indent=2), encoding="utf-8")
        print(f"Exported model bundle to {dest} ({dest.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
