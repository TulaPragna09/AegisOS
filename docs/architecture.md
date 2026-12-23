# AegisOS Architecture Overview (Beginner-Friendly Guide)

## 1. Why a System Service Instead of a Normal App?

In Android, an ordinary app runs in its own isolated sandbox (`app_process`) with limited privileges. By contrast, core Android services (like `ActivityManagerService`, `PackageManagerService`, and `LocationManagerService`) live inside a privileged process called **`system_server`** and extend `com.android.server.SystemService`.

AegisOS is architected as a genuine `system_server` service named **`AegisSecurityService`**:
- **Server side (`system_server`):** Hosts `AegisSecurityService`, enforces Android permissions and SELinux rules, extracts security features, runs lightweight local inference (no Python inside `system_server`), and records bounded event logs.
- **IPC boundary (Binder + AIDL):** Apps never call Java methods inside `system_server` directly. Instead, `IAegisSecurityService.aidl` defines a strict cross-process contract over Android's **Binder IPC** mechanism.
- **Client side (`AegisClient`):** A separate user-facing Android application that obtains `AegisSecurityManager` (via `Context.getSystemService(...)` in AOSP) and displays real analysis results, explanations, alerts, and history returned by `AegisSecurityService`.

## 2. Security, Privacy & Stability Boundaries

1. **Event-driven, not invasive:** The service analyzes URLs, SMS text, or package metadata **only when explicitly submitted by an authorized client**. It does not silently read private SMS inboxes or continuously spy on user actions.
2. **Permission enforcement:** Every sensitive Binder method checks caller identity (`Binder.getCallingUid()`) and requires explicit permissions (`ACCESS_AEGIS_SECURITY` / `MANAGE_AEGIS_SECURITY`).
3. **`system_server` safety:** Heavy Python runtimes do not belong inside `system_server`. Models are trained offline in Python (`ml/`), evaluated on real datasets, and exported as compact numeric parameters for fast, deterministic pure-Java execution on a bounded worker executor.
4. **SELinux integrity:** Service registration uses dedicated SELinux types (`aegis_security_service`) in `service_contexts` and `.te` rules without disabling SELinux Enforcing mode.

## 3. Plan B vs. Plan A Execution Model

- **Plan B (Current Windows Laptop):** We develop and unit-test the exact Java/AIDL source code, ML models, and `AegisClient` UI locally. For pre-AOSP UI testing, `client-app/src/com/aegis/client/staging/StagingAegisBinderService.java` provides a clearly labeled local `Service` (`:aegis_staging`) implementing the exact `IAegisSecurityService` AIDL interface so the UI and cross-process Binder serialization can be tested before compiling AOSP.
- **Plan A (University Linux Workstation):** Once AOSP is synced and built on a 64-bit Linux machine (64 GB RAM, 400+ GB SSD), the code from `aosp-framework/` is placed into `frameworks/base` and `system/sepolicy`, compiled into `system.img`, and verified inside `system_server` via `adb shell service list`, `dumpsys aegis_security`, and `logcat`.
