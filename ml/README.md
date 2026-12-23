# AegisOS Offline AI/ML Detection Modules

This directory contains the offline training, evaluation, and model export pipelines for AegisOS's three security detection components.

## 1. Local Inference Deployment Investigation (Why No Python in `system_server`)

- **Why Python cannot run inside `system_server`:** `system_server` is Android's critical framework process; embedding CPython would add tens of megabytes of memory overhead, native stability risk, and unsupported build dependencies.
- **TensorFlow Lite / LiteRT vs. Pure-Java Weight Execution:**
  - **LiteRT / TensorFlow Lite** is well suited for isolated native services or app-level inference with deep neural architectures (CNNs/Transformers). However, loading native C++ JNI shared libraries (`libtensorflowlite_jni.so`) directly inside `system_server` increases `system_server` crash surface and SELinux/APEX complexity.
  - **Chosen AegisOS Format (Compact JSON Weight Bundles + Pure-Java Inference):** All three models are trained offline in Python (`NumPy`/`SciPy`) and exported as deterministic JSON weight bundles totaling **~370 KB** (`url_phishing_model.json`: 47 KB, `sms_phishing_model.json`: 211 KB, `app_risk_model.json`: 121 KB). `AegisSecurityService` executes them directly in pure Java with `< 1 ms` latency, zero third-party JAR/JNI dependencies, and `1e-6` numerical parity with Python.

## 2. Verified Dataset & Model Evaluation Results (Held-Out 20% Stratified Splits)

| Component | Documented Dataset | Algorithm | Accuracy | Precision | Recall | F1 | ROC-AUC |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **A. URL Phishing** | UCI PhiUSIIL (`967`, 235,370 unique URLs, lexical features only) | Compact MLP (`23->32->16->1`) | **0.9964** | 0.9991 | 0.9925 | 0.9958 | 0.9986 |
| **B. SMS Phishing/Spam** | UCI SMS Spam Collection (`228`, 5,169 unique SMS) | TF-IDF (3,000 terms) + Structural + Logistic Regression | **0.9836** | 0.9597 | 0.9084 | 0.9333 | 0.9940 |
| **C. App Risk Analysis** | UCI NATICUSdroid (`722`, 29,332 apps, 86 permissions) | Compact MLP (`86->32->16->1`) | **0.9671** | 0.9722 | 0.9619 | 0.9670 | 0.9929 |

> **Important Note on Scope:**
> - The URL model intentionally uses **only lexical URL string features** (no live webpage HTML scraping), preventing feature leakage and keeping `system_server` free of outbound network dependencies.
> - The SMS model is trained on UCI SMS Spam Collection (`ham` vs `spam`), which covers fraudulent/promotional SMS lures; real-world deployment would additionally incorporate regional smishing corpora.
> - The App Risk model evaluates static requested Android permissions (`PackageManager.GET_PERMISSIONS`), which serves as a fast permission-risk triage signal rather than full bytecode/dynamic sandbox analysis.

## 3. Reproducing Training & Tests

```powershell
ml\.venv\Scripts\python.exe ml\datasets\download_datasets.py
ml\.venv\Scripts\python.exe ml\url_phishing\train_url.py
ml\.venv\Scripts\python.exe ml\sms_phishing\train_sms.py
ml\.venv\Scripts\python.exe ml\app_risk\train_app_risk.py
ml\.venv\Scripts\python.exe -m pytest ml\tests\test_ml_pipeline.py -v
```
