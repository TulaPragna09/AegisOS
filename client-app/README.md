# AegisClient Android Application

**AegisClient** is the separate user interface for AegisOS (`com.aegis.client`). It communicates strictly over Binder IPC using `AegisSecurityManager` and `IAegisSecurityService.aidl`.

## Modes of Operation (Plan B vs. Plan A)

- **Plan B (Pre-AOSP Testing):** Connects via `bindService()` to `StagingAegisBinderService` running in a separate `:aegis_staging` process. The UI explicitly displays a banner indicating Plan B Staging Mode (`NOT system_server`).
- **Plan A (Custom AOSP OS):** Resolves `"aegis_security"` directly from Android's `ServiceManager` (`system_server`) and displays `MODE: AOSP system_server`.

## Building the APK Locally

```powershell
powershell -ExecutionPolicy Bypass -File client-app\build_apk.ps1
```

Output: `client-app/build/AegisClient-debug.apk` (gitignored binary artifact).
