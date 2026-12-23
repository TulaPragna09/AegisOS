# AegisOS — Plan B Verification & Next Steps Report

> [!IMPORTANT]
> All components below were developed and tested on your Windows 11 laptop (`7.70 GB` RAM) under **Plan B (Pre-AOSP Staging)**.
> - `AegisSecurityService` is implemented and compile-verified against Android 34, but **has NOT yet been compiled into an AOSP `system.img` or run inside `system_server`** (pending Plan A university Linux workstation access).
> - Your **OPPO A53** has **not** been modified or flashed.

---

## 1. Installed Free Toolchain (Verified)

| Tool | Verified Version / Location |
| :--- | :--- |
| **PortableGit** | `2.56.1.windows.2` (`D:\DevTools\Git`) |
| **Python** | `3.12.10` (`ml\.venv` with `numpy`, `pandas`, `scipy`, `requests`, `pytest`) |
| **Eclipse Temurin OpenJDK** | `17.0.21.1+2` (`D:\DevTools\jdk-17.0.21.1+2`) |
| **Android SDK & Platform Tools** | `adb` / `fastboot` `37.0.3-16887417`, `platforms;android-34`, `build-tools;34.0.0` (`D:\Android\Sdk`) |
| **Visual Studio Code** | `1.149.1` with Desktop shortcut + Python, Java, Gradle, and XML extensions |

---

## 2. Offline AI/ML Detection Results (`ml/`)

All three models were trained and evaluated on documented **UCI Machine Learning Repository** datasets using held-out 20% stratified splits:

| Component | Dataset | Selected Algorithm | Accuracy | Precision | Recall | F1 | ROC-AUC |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **A. URL Phishing** | UCI PhiUSIIL (`967`, 235,370 deduplicated URLs, lexical features only) | Compact MLP (`23->32->16->1`) | **0.9964** | 0.9991 | 0.9925 | 0.9958 | 0.9986 |
| **B. SMS Phishing/Spam** | UCI SMS Spam Collection (`228`, 5,169 deduplicated SMS) | TF-IDF (3,000 terms) + Structural + Logistic Regression | **0.9836** | 0.9597 | 0.9084 | 0.9333 | 0.9940 |
| **C. App Risk Analysis** | UCI NATICUSdroid (`722`, 29,332 apps, 86 permissions) | Compact MLP (`86->32->16->1`) | **0.9671** | 0.9722 | 0.9619 | 0.9670 | 0.9929 |

---

## 3. Verified AOSP Service, Binder Contract & Client APK

1. **AIDL & Framework API (`aosp-framework/core/`):**
   - `IAegisSecurityService.aidl`, `AegisRiskReport`, `AegisSecurityEvent`, and `AegisSecurityManager` compile cleanly with `aidl.exe` and `javac` against `android-34/android.jar`.
2. **`AegisSecurityService` & Pure-Java Engine (`aosp-framework/services/`):**
   - `AegisSecurityService.java` (extending `SystemService`, enforcing `ACCESS_AEGIS_SECURITY` / `MANAGE_AEGIS_SECURITY`, supporting `dumpsys`), `AegisSecurityCore.java`, `AegisInferenceEngine.java`, `UrlFeatureExtractor.java`, `SmsFeatureExtractor.java`, and `SecurityEventStore.java`.
   - **Java Host Test Suite (`AegisSecurityCoreTest`):** **10/10 passed** (feature extraction, URL/SMS/App inference, permission denial enforcement, input bounds validation, 200-event ring buffer eviction, `dump()`, and `17 ms` for 100 URL inferences).
   - **Python Test Suite + Cross-Language Parity (`pytest`):** **5/5 passed** (`|prob_python - prob_java| < 1e-6` verified across URL, SMS, and App models).
3. **`AegisClient` Android APK (`client-app/`):**
   - Built and v3-signed `client-app/build/AegisClient-debug.apk` cleanly (`apksigner verify` passed).
   - Includes Dashboard, URL Scan, SMS Scan, App Permission Risk Analyzer, and Alerts & History screens communicating over cross-process Binder IPC to the clearly labeled Plan B `:aegis_staging` service.

---

## 4. Next Steps When Plan A University Linux Workstation Is Ready

1. Request a **64-bit x86_64 Ubuntu 22.04/24.04** workstation/server with **64 GB RAM** (or 32 GB + swap) and **450–500 GB SSD**.
2. Clone this repository onto the Linux machine, sync a stable AOSP branch (`android-14.0.0_r*` or `android-15.0.0_r*`), and build an **unmodified Cuttlefish baseline** (`aosp_cf_x86_64_phone`) first.
3. Verify exact paths and `Android.bp` targets in the synced AOSP tree, apply [aosp_integration_blueprint.md](file:///c:/Users/Asus/Desktop/Aegis_os/aosp-framework/patches/aosp_integration_blueprint.md) and the SELinux drafts in `aosp-framework/sepolicy/`.
4. Rebuild, boot Cuttlefish, and verify `adb shell service list`, `adb shell dumpsys aegis_security`, `logcat` (zero `avc: denied` errors), and `AegisClient` showing `MODE: AOSP system_server`.
