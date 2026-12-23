# Plan A Migration Guide: Moving from Plan B to Genuine AOSP

> [!NOTE]
> Exact file paths and `Android.bp` module definitions **must be verified directly inside the checked-out AOSP branch** before modifying files. The mapping below shows how our Plan B modules map to standard AOSP framework directories.

| Plan B Repository Path | Target AOSP Path (Verify on Target Branch) | Purpose |
| :--- | :--- | :--- |
| `aosp-framework/core/java/android/security/aegis/*.aidl` | `frameworks/base/core/java/android/security/aegis/` | AIDL Binder interface & Parcelable definitions |
| `aosp-framework/core/java/android/security/aegis/AegisSecurityManager.java` | `frameworks/base/core/java/android/security/aegis/` | Client-facing Manager API |
| `aosp-framework/services/core/java/com/android/server/aegis/` | `frameworks/base/services/core/java/com/android/server/aegis/` | `AegisSecurityService`, local inference engine, bounded history store |
| `aosp-framework/patches/aosp_integration_blueprint.md` | `frameworks/base/services/java/com/android/server/SystemServer.java` | Register `AegisSecurityService` in `startOtherServices()` |
| `aosp-framework/patches/aosp_integration_blueprint.md` | `frameworks/base/core/java/android/app/SystemServiceRegistry.java` + `Context.java` | Register `Context.AEGIS_SECURITY_SERVICE` fetcher |
| `aosp-framework/patches/aosp_integration_blueprint.md` | `frameworks/base/core/res/AndroidManifest.xml` | Declare `ACCESS_AEGIS_SECURITY` and `MANAGE_AEGIS_SECURITY` permissions |
| `aosp-framework/sepolicy/` | `system/sepolicy/private/` (or device/system_ext sepolicy) | Define `aegis_security_service` and `aegis_model_file` in `service.te`, `service_contexts`, `file.te`, `file_contexts`, `aegis_security.te` |
| `client-app/` | `packages/apps/AegisClient/` (privileged APK) | Compiled via `client-app/Android.bp` and switches automatically to `system_server` `aegis_security` |

## Why OPPO A53 Is Not Targeted for Custom AOSP Flashing

- Your current phone (**OPPO A53**) is **never modified or flashed** in this project.
- Many retail OPPO devices have restricted bootloader unlocking and lack official AOSP device trees and downloadable `vendor.img` driver binaries, creating a high risk of bricking.
- In Plan A, we will first demonstrate AegisOS on **Cuttlefish / AOSP Emulator**, and only evaluate physical flashing if you obtain a confirmed AOSP-compatible unlocked device (such as a Google Pixel with official factory recovery images).
