"""Train, evaluate, and export the SMS Phishing/Spam Detection model."""

from __future__ import annotations

import json
import pathlib
import sys

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from features import STRUCTURAL_FEATURE_NAMES, extract_sms_structural_features, tokenize_sms
from ml.common.ml_core import (
    DenseScaler,
    LogisticRegressionL2,
    SublinearTfidfVectorizer,
    compute_binary_metrics,
    stratified_split_indices,
)


def main() -> None:
    data_path = ROOT / "ml" / "datasets" / "raw" / "sms_spam" / "SMSSpamCollection"
    out_dir = ROOT / "ml" / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    java_res_dir = ROOT / "aosp-framework" / "services" / "core" / "resources" / "aegis_models"
    java_res_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(
        data_path,
        sep="\t",
        header=None,
        names=["label", "text"],
        encoding="utf-8",
    ).dropna()
    df["text"] = df["text"].astype(str)
    df = df.drop_duplicates(subset=["text"]).reset_index(drop=True)
    y = (df["label"].str.strip().str.lower() == "spam").astype(int).to_numpy()

    print(f"Deduplicated SMS samples: {len(df)} (spam/phishing={int(y.sum())}, ham={int((1 - y).sum())})")

    X_text = df["text"].tolist()
    X_struct = np.array([extract_sms_structural_features(t) for t in X_text], dtype=np.float64)

    idx_train, idx_test = stratified_split_indices(y, test_size=0.20, seed=42)
    y_train, y_test = y[idx_train], y[idx_test]

    train_texts = [X_text[i] for i in idx_train]
    test_texts = [X_text[i] for i in idx_test]

    vectorizer = SublinearTfidfVectorizer(tokenizer=tokenize_sms, max_features=3000)
    X_tfidf_train = vectorizer.fit_transform(train_texts)
    X_tfidf_test = vectorizer.transform(test_texts)

    scaler = DenseScaler()
    X_struct_train = scaler.fit_transform(X_struct[idx_train])
    X_struct_test = scaler.transform(X_struct[idx_test])

    X_train = hstack([X_tfidf_train, csr_matrix(X_struct_train)], format="csr")
    X_test = hstack([X_tfidf_test, csr_matrix(X_struct_test)], format="csr")

    clf = LogisticRegressionL2(c_reg=3.0, class_weight="balanced", max_iter=500)
    clf.fit(X_train, y_train)

    y_prob = clf.predict_proba(X_test)
    metrics = compute_binary_metrics("Tfidf + Structural + LogisticRegression (SMS)", y_test, y_prob)
    metrics["train_samples"] = int(len(y_train))
    metrics["test_samples"] = int(len(y_test))

    print("\n=== SMS Phishing/Spam Detection Metrics ===")
    print(json.dumps(metrics, indent=2))

    vocab = vectorizer.vocabulary_
    idf = vectorizer.idf_
    coefs = clf.coef_
    n_vocab = len(vocab)

    vocab_terms = {
        term: {"idf": float(idf[col_idx]), "weight": float(coefs[col_idx])}
        for term, col_idx in vocab.items()
    }
    struct_weights = [float(w) for w in coefs[n_vocab:]]

    export_bundle = {
        "schema_version": 1,
        "task": "sms_phishing",
        "dataset": "UCI SMS Spam Collection (ID 228, deduplicated)",
        "model_type": "tfidf_structural_logreg",
        "sublinear_tf": True,
        "intercept": float(clf.intercept_),
        "structural_feature_names": STRUCTURAL_FEATURE_NAMES,
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),
        "structural_weights": struct_weights,
        "vocab": vocab_terms,
        "metrics": metrics,
    }

    for dest in (out_dir / "sms_phishing_model.json", java_res_dir / "sms_phishing_model.json"):
        dest.write_text(json.dumps(export_bundle), encoding="utf-8")
        print(f"Exported model bundle to {dest} ({dest.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
