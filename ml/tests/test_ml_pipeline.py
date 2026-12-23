"""Unit tests for AegisOS offline ML feature extractors and exported model bundles."""

from __future__ import annotations

import json
import math
import pathlib
import subprocess
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from ml.sms_phishing.features import (
    STRUCTURAL_FEATURE_NAMES,
    extract_sms_structural_features,
    tokenize_sms,
)
from ml.url_phishing.features import FEATURE_NAMES, extract_url_features


def _eval_mlp(bundle: dict, x: list[float]) -> float:
    mean = np.array(bundle["scaler_mean"], dtype=np.float64)
    scale = np.array(bundle["scaler_scale"], dtype=np.float64)
    a = (np.array(x, dtype=np.float64) - mean) / scale
    for layer in bundle["layers"]:
        w = np.array(layer["weights"], dtype=np.float64)
        b = np.array(layer["biases"], dtype=np.float64)
        z = a @ w + b
        if layer["activation"] == "relu":
            a = np.maximum(0.0, z)
        else:
            z = np.clip(z, -40.0, 40.0)
            a = 1.0 / (1.0 + np.exp(-z))
    return float(a[0])


def _eval_sms(bundle: dict, text: str) -> float:
    toks = tokenize_sms(text)
    counts: dict[str, int] = {}
    vocab = bundle["vocab"]
    for t in toks:
        if t in vocab:
            counts[t] = counts.get(t, 0) + 1
    weighted = {}
    sq_norm = 0.0
    for t, c in counts.items():
        val = (1.0 + math.log(c)) * vocab[t]["idf"]
        weighted[t] = val
        sq_norm += val * val
    norm = math.sqrt(sq_norm) if sq_norm > 0.0 else 1.0
    score = float(bundle["intercept"])
    for t, val in weighted.items():
        score += (val / norm) * vocab[t]["weight"]

    struct_vals = extract_sms_structural_features(text)
    for i, val in enumerate(struct_vals):
        std_val = (val - bundle["scaler_mean"][i]) / bundle["scaler_scale"][i]
        score += std_val * bundle["structural_weights"][i]

    score = max(-40.0, min(40.0, score))
    return 1.0 / (1.0 + math.exp(-score))


def test_url_feature_length_and_ip_detection() -> None:
    feats = extract_url_features("http://192.168.1.10:8080/login/verify?user=a@b")
    assert len(feats) == len(FEATURE_NAMES)
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}
    assert feats[idx["is_http"]] == 1.0
    assert feats[idx["is_https"]] == 0.0
    assert feats[idx["has_ip_host"]] == 1.0
    assert feats[idx["has_non_standard_port"]] == 1.0
    assert feats[idx["has_at_symbol"]] == 1.0
    assert feats[idx["suspicious_token_count"]] >= 2.0


def test_sms_feature_and_model_bundle() -> None:
    bundle_path = ROOT / "ml" / "artifacts" / "sms_phishing_model.json"
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert len(bundle["structural_feature_names"]) == len(STRUCTURAL_FEATURE_NAMES)

    risky = "URGENT! Your bank account is suspended. Verify now at http://bit.ly/fake123 or call 889900"
    benign = "Hey, are we still meeting at the library at 3pm for our project review?"
    p_risky = _eval_sms(bundle, risky)
    p_benign = _eval_sms(bundle, benign)
    assert 0.0 <= p_risky <= 1.0
    assert 0.0 <= p_benign <= 1.0
    assert p_risky > p_benign
    assert p_risky > 0.7
    assert p_benign < 0.3


def test_app_risk_model_bundle_and_ordering() -> None:
    bundle_path = ROOT / "ml" / "artifacts" / "app_risk_model.json"
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    names = bundle["feature_names"]
    assert len(names) == 86

    # Minimal benign app (INTERNET only) vs suspicious permission combination
    vec_low = [1.0 if n == "android.permission.INTERNET" else 0.0 for n in names]
    high_risk_perms = {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_PHONE_STATE",
        "android.permission.INTERNET",
        "android.permission.SYSTEM_ALERT_WINDOW",
    }
    vec_high = [1.0 if n in high_risk_perms else 0.0 for n in names]

    p_low = _eval_mlp(bundle, vec_low)
    p_high = _eval_mlp(bundle, vec_high)
    assert p_high > p_low
    assert p_high > 0.7


def test_url_model_bundle_and_ordering() -> None:
    bundle_path = ROOT / "ml" / "artifacts" / "url_phishing_model.json"
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert len(bundle["feature_names"]) == len(FEATURE_NAMES)

    p_safe = _eval_mlp(bundle, extract_url_features("https://www.wikipedia.org"))
    p_phish = _eval_mlp(
        bundle,
        extract_url_features("http://secure-login-verify.account-update.ru/paypal/signin?id=12345"),
    )
    assert p_phish > p_safe
    assert p_phish > 0.7
    assert p_safe < 0.4


def test_python_java_numerical_parity() -> None:
    java_exe = pathlib.Path(r"D:\DevTools\jdk-17.0.21.1+2\bin\java.exe")
    classes_dir = ROOT / "aosp-framework" / "build" / "host-classes"
    assert java_exe.exists() and classes_dir.exists()

    def run_java(mode: str, payload: str) -> float:
        out = subprocess.check_output(
            [str(java_exe), "-cp", str(classes_dir), "com.android.server.aegis.ParityCli", mode, payload],
            cwd=str(ROOT),
            text=True,
        ).strip()
        return float(out)

    url_bundle = json.loads((ROOT / "ml" / "artifacts" / "url_phishing_model.json").read_text(encoding="utf-8"))
    for test_url in [
        "https://www.wikipedia.org",
        "http://192.168.1.10:8080/login/verify?user=a@b",
        "http://secure-login-verify.account-update.ru/paypal/signin?id=12345",
    ]:
        py_p = _eval_mlp(url_bundle, extract_url_features(test_url))
        java_p = run_java("url", test_url)
        assert abs(py_p - java_p) < 1e-6, f"URL parity mismatch for {test_url}: {py_p} vs {java_p}"

    sms_bundle = json.loads((ROOT / "ml" / "artifacts" / "sms_phishing_model.json").read_text(encoding="utf-8"))
    for test_sms in [
        "Hey, are we still meeting at the library at 3pm?",
        "URGENT! Your bank account is suspended. Verify now at http://bit.ly/fake123 or call 889900",
    ]:
        py_p = _eval_sms(sms_bundle, test_sms)
        java_p = run_java("sms", test_sms)
        assert abs(py_p - java_p) < 1e-6, f"SMS parity mismatch: {py_p} vs {java_p}"

    app_bundle = json.loads((ROOT / "ml" / "artifacts" / "app_risk_model.json").read_text(encoding="utf-8"))
    names = app_bundle["feature_names"]
    perms = [
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_PHONE_STATE",
        "android.permission.INTERNET",
        "android.permission.SYSTEM_ALERT_WINDOW",
    ]
    vec = [1.0 if n in perms else 0.0 for n in names]
    py_app_p = _eval_mlp(app_bundle, vec)
    java_app_p = run_java("app", ",".join(perms))
    assert abs(py_app_p - java_app_p) < 1e-6, f"App parity mismatch: {py_app_p} vs {java_app_p}"
