# Part 3 Testing & Verification Plan — AegisOS

This testing plan separates **what has already been executed and verified in Plan B** from **what will be executed on Cuttlefish in Plan A**.

---

## 1. Already Executed & Verified (Plan B — Windows 11)

| Test Suite | Command | Scope & Verified Result |
| :--- | :--- | :--- |
| **ML Pipeline & Python-vs-Java Parity** | `ml\.venv\Scripts\python.exe -m pytest ml\tests\test_ml_pipeline.py -v` | **5/5 passed** — feature extraction, URL/SMS/App ordering, and `< 1e-6` probability parity between Python and `AegisInferenceEngine` Java. |
| **AegisSecurityCore Java Host Tests** | `java -cp aosp-framework\build\host-classes com.android.server.aegis.AegisSecurityCoreTest` | **11/11 passed** — MiniJson parsing, URL/SMS feature parity, URL/SMS/App scoring, `SecurityException` checks, input bounds validation, 200-event ring buffer, `--json` dumpsys, concurrent calls, and 100 URL inferences in `14 ms`. |
| **Android 34 AIDL & Service Compile Check** | `aidl.exe` + `javac` against `android-34/android.jar` + compile stubs | **Exit code 0** — verifies `IAegisSecurityService.aidl`, `AegisRiskReport`, `AegisSecurityEvent`, `AegisSecurityManager`, and `AegisSecurityService.java`. |
| **AegisClient APK Build & Sign** | `powershell -ExecutionPolicy Bypass -File client-app\build_apk.ps1` | **Exit code 0** — builds and v3-signs `AegisClient-debug.apk` (`apksigner verify` passed). |

---

## 2. Planned Verification Suite (Plan A — Cuttlefish on University Linux)

Once AOSP builds and boots in Cuttlefish, execute these 7 verification categories and record real outputs/logs:

1. **Service Startup & Registration:**
   - `adb shell service list | grep aegis_security`
   - `adb shell dumpsys aegis_security` and `adb shell dumpsys aegis_security --json`
   - `adb logcat -d | grep AegisSecurityService` (verify `SYSTEM_SERVICES_READY` and `BOOT_COMPLETED` without errors).
2. **SELinux Mandatory Access Control:**
   - `adb shell getenforce` must return `Enforcing`.
   - `adb logcat -d | grep "avc:.*denied"` must show zero denials for `aegis_security_service` or `aegis_model_file` during normal privileged client usage.
   - Verify an unprivileged test app (`untrusted_app`) is **denied** `service_manager find` on `aegis_security`.
3. **Binder IPC & Parcelable Round-Trip:**
   - Submit URL, SMS, and package scan requests from `AegisClient` and inspect `getRecentEvents(50)` to confirm caller UID, timestamps, explanations, and scores persist across processes (`com.aegis.client` -> `system_server`).
4. **Permission Enforcement:**
   - Test an app without `ACCESS_AEGIS_SECURITY` / `MANAGE_AEGIS_SECURITY` and verify `SecurityException` is thrown by `system_server`.
5. **End-to-End Detection Accuracy & Explanations:**
   - Test real phishing vs benign URLs, smishing vs ham SMS messages, and low-permission vs high-permission installed packages inside Cuttlefish; capture screenshots and `dumpsys` logs.
6. **Error Handling & `system_server` Stability:**
   - Submit empty/blank/oversized (`> 2048` URL, `> 4096` SMS) inputs and nonexistent package names; verify graceful `IllegalArgumentException` returned to client with **zero** `system_server` restarts (`adb shell pidof system_server` stays unchanged!).
7. **CPU & Memory Footprint:**
   - Run `adb shell dumpsys meminfo system` and `adb shell top -n 1 -p $(adb shell pidof system_server)` before and after 100 scans to document exact memory and CPU overhead inside `system_server`.
