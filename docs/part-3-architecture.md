# Part 3 Architecture — AOSP `system_server` & Cuttlefish Integration

## 1. End-to-End System Topology

```mermaid
flowchart TB
    subgraph AppLayer ["Privileged Client Process (com.aegis.client / priv_app)"]
        UI["MainActivity (Dashboard, URL/SMS/App Tabs, Alerts & History)"]
        BRIDGE["AegisClientBridge (Selects ServiceManager vs Plan B :aegis_staging)"]
        MGR["AegisSecurityManager"]
    end

    subgraph KernelIPC ["Linux Kernel Binder Driver + ServiceManager"]
        SM["servicemanager ('aegis_security' -> u:object_r:aegis_security_service:s0)"]
        SE_CHECK["SELinux MAC Check (priv_app:find allowed; untrusted_app:denied)"]
    end

    subgraph SystemServer ["Android system_server Process"]
        SS["SystemServer.startOtherServices() -> SystemServiceManager"]
        SVC["AegisSecurityService (extends SystemService)"]
        CORE["AegisSecurityCore (Validation, Single Worker Thread, Timeout Guard)"]
        ENG["AegisInferenceEngine (Pure Java MLP + TF-IDF LogReg)"]
        STORE["SecurityEventStore (200-entry Ring Buffer + dumpsys --json)"]
        PM["PackageManager (GET_PERMISSIONS lookup)"]
    end

    subgraph SystemPartition ["/system Partition (system.img)"]
        MODELS["/system/etc/aegis/models/*.json (u:object_r:aegis_model_file:s0)"]
        PRIVXML["/system/etc/permissions/privapp-permissions-aegis.xml"]
    end

    UI --> BRIDGE --> MGR
    MGR -->|"IAegisSecurityService.aidl transact"| SM
    SM -.-> SE_CHECK
    SM -->|"Binder IPC"| SVC
    SS -->|"mSystemServiceManager.startService()"| SVC
    SVC --> CORE
    CORE --> ENG
    CORE --> STORE
    SVC -->|"Binder.clearCallingIdentity()"| PM
    MODELS -->|"Read once at onStart()"| ENG
    PRIVXML -.->|"Boot PrivApp allowlist"| SS
```

---

## 2. How `AegisSecurityService` Integrates into AOSP `system_server`

1. **Startup Lifecycle (`SystemServer.java`):**
   - During Android boot, `Zygote` spawns `system_server`.
   - Inside `SystemServer.startOtherServices()`, `mSystemServiceManager.startService(AegisSecurityService.class)` instantiates `AegisSecurityService(Context)` and invokes `onStart()`.
   - In `onStart()`, `AegisSecurityService` loads the 3 exported ML JSON files (~379 KB total) from `/system/etc/aegis/models/` (falling back cleanly to classpath resources if present), wraps `AegisSecurityCore` with `AndroidPermissionGate`, and calls `publishBinderService("aegis_security", mBinderService)`.
   - Error resilience: model loading is wrapped in `try/catch (Throwable)` so even if a model file is missing, `system_server` logs an error via `Slog.e` instead of boot-looping.
   - During `onBootPhase(int phase)`, `AegisSecurityService` tracks `PHASE_SYSTEM_SERVICES_READY` (`500`) and `PHASE_BOOT_COMPLETED` (`1000`).

---

## 3. Required Android Framework Modifications

| File in `frameworks/base` | Purpose |
| :--- | :--- |
| `core/java/android/security/aegis/IAegisSecurityService.aidl` | Defines the cross-process Binder IPC methods (`analyzeUrl`, `analyzeSms`, `analyzeApplication`, `getRecentEvents`, `clearEventHistory`, `getServiceStatus`). |
| `core/java/android/security/aegis/AegisRiskReport.aidl` + `.java` | `Parcelable` report carrying risk score (0–100), probability, level, reasons, and recommendations. |
| `core/java/android/security/aegis/AegisSecurityEvent.aidl` + `.java` | `Parcelable` summary event for history and alerts. |
| `core/java/android/security/aegis/AegisSecurityManager.java` | Client-side wrapper around `IAegisSecurityService` (`@hide` annotated for Metalava API check safety). |
| `core/java/android/content/Context.java` | Adds `public static final String AEGIS_SECURITY_SERVICE = "aegis_security";` (`@hide`). |
| `core/java/android/app/SystemServiceRegistry.java` | Registers `CachedServiceFetcher<AegisSecurityManager>` so authorized apps can call `context.getSystemService(...)`. |
| `core/res/AndroidManifest.xml` | Declares `ACCESS_AEGIS_SECURITY` and `MANAGE_AEGIS_SECURITY` with `android:protectionLevel="signature\|privileged"`. |
| `services/core/java/com/android/server/aegis/*` | `AegisSecurityService`, `AegisSecurityCore`, `AegisInferenceEngine`, feature extractors, `MiniJson`, and `SecurityEventStore`. |
| `services/java/com/android/server/SystemServer.java` | Starts `AegisSecurityService` in `startOtherServices()`. |

---

## 4. Binder/AIDL Registration & Permission Model

1. **Registration:** `publishBinderService("aegis_security", mBinderService)` registers the Binder stub with Android's native `servicemanager`.
2. **Access Control (Defense in Depth):**
   - **Layer 1 (SELinux):** Only `priv_app` (and `system_server`) has `service_manager find` on `aegis_security_service`; `untrusted_app` is blocked at the kernel/servicemanager layer before even reaching Java.
   - **Layer 2 (Android Permissions):** Every Binder method enforces `android.permission.ACCESS_AEGIS_SECURITY` (or `MANAGE_AEGIS_SECURITY` for `clearEventHistory()`) via `Context.enforceCallingOrSelfPermission(...)`.
   - **Layer 3 (Privileged Allowlist):** `privapp-permissions-aegis.xml` allows `com.aegis.client` to hold `signature|privileged` permissions on `/system/priv-app/`.
   - **Layer 4 (`Binder.clearCallingIdentity()`):** When `analyzeApplication(packageName)` queries `PackageManager.GET_PERMISSIONS`, it temporarily clears calling identity (after verifying the caller's permission!) and always restores it in a `finally` block.

---

## 5. SELinux Integration Requirements

- `service.te`: `type aegis_security_service, system_server_service, service_manager_type;`
- `service_contexts`: `aegis_security u:object_r:aegis_security_service:s0`
- `file.te`: `type aegis_model_file, file_type, system_file_type;`
- `file_contexts`: `/system/etc/aegis/models(/.*)? u:object_r:aegis_model_file:s0`
- `aegis_security.te`: Grants `system_server` `service_manager { add find }` and read-only `aegis_model_file` permissions, and grants `priv_app` `service_manager find`. SELinux stays strictly **Enforcing**.

---

## 6. How the ML Engine Communicates with the Android Framework

- Python is **never** embedded inside `system_server`.
- Offline Python training (`ml/`) exports deterministic JSON weight bundles (`~379 KB` total):
  - `url_phishing_model.json` (`47 KB`): 23 lexical features -> standardization -> `23->32->16->1` ReLU+Sigmoid MLP.
  - `sms_phishing_model.json` (`211 KB`): 3,000-term sublinear TF-IDF + 8 structural features -> Logistic Regression.
  - `app_risk_model.json` (`121 KB`): 86 binary Android permission indicators -> `86->32->16->1` ReLU+Sigmoid MLP.
- Inside `system_server`, `AegisInferenceEngine` loads these JSON files once at boot into memory and evaluates each Binder request on a **single daemon worker thread** (`AegisSecurityWorker`) with a `2,500 ms` timeout guard (`INFERENCE_TIMEOUT_MS`), protecting Binder threads and `system_server` responsiveness.

---

## 7. Cuttlefish-Based Testing Architecture (Plan A)

1. **Host Environment:** University 64-bit x86_64 Ubuntu Linux workstation with `/dev/kvm` enabled, 64 GB RAM, and 450+ GB SSD.
2. **Build Target:** `lunch aosp_cf_x86_64_phone-trunk_staging-userdebug` (verify exact lunch target on synced branch), compiled with `m`.
3. **Runtime Topology:** `launch_cvd` boots the modified `system.img` inside a KVM virtual Android device exposed over `adb` (`localhost:6520` / standard `adb`).
4. **Verification Pipeline:** `scripts/verify_cuttlefish_aegis.sh` confirms `getenforce == Enforcing`, `aegis_security` in `service list`, `dumpsys aegis_security --json`, zero `avc: denied` messages in `logcat`, `system_server` memory footprint, and interactive `AegisClient` execution displaying **`SYSTEM_SERVER MODE`**.
