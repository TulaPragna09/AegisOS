# AOSP `system_server` Integration Guide (Step-by-Step for Beginners)

Follow this guide **only after** your unmodified Cuttlefish baseline boots cleanly per [linux-workstation-setup.md](file:///c:/Users/Asus/Desktop/Aegis_os/docs/linux-workstation-setup.md).

---

## Step 1: Clone the AegisOS Repository Alongside AOSP

```bash
cd ~
git clone <your-aegis-os-github-url> Aegis_os
```

Preview the files to be staged (dry run makes zero edits):

```bash
bash ~/Aegis_os/scripts/linux_apply_aegis.sh ~/aosp --dry-run
```

If all baseline AOSP paths check out as `[OK]`, apply the staged copy:

```bash
bash ~/Aegis_os/scripts/linux_apply_aegis.sh ~/aosp --apply
```

---

## Step 2: Verify Target `Android.bp` & Framework Paths in Your Synced Branch

Before editing framework files, verify these exact files exist and inspect how existing services (such as `ClipboardService` or `BiometricService`) are wired in your branch:

- `frameworks/base/Android.bp` (verify `core/java/**/*.aidl` and `services/core/java/**/*.java` are picked up automatically by the `framework-minus-apex` and `services.core` filegroups—inspect `frameworks/base/services/core/Android.bp`)
- `frameworks/base/core/java/android/content/Context.java`
- `frameworks/base/core/java/android/app/SystemServiceRegistry.java`
- `frameworks/base/core/res/AndroidManifest.xml`
- `frameworks/base/services/java/com/android/server/SystemServer.java`
- `system/sepolicy/private/` (check `service.te`, `service_contexts`, `file.te`, `file_contexts`, `system_server.te`, `priv_app.te`, plus any `system/sepolicy/prebuilts/api/<ver>/private/` freeze copies if your branch enforces API-frozen sepolicy compatibility checks!)

> [!WARNING]
> On Android 13/14/15, `system/sepolicy` maintains versioned snapshots under `system/sepolicy/prebuilts/api/<api_level>/private/` for Treble compatibility. When adding a new private type in `system/sepolicy/private/service.te` or `file.te`, check how existing recent services are added or whether `private/` types need to be kept out of `public/` to avoid `sepolicy_tests` / `checkfc` mismatches.

---

## Step 3: Apply the 4 Framework Modifications

Using [aosp_integration_blueprint.md](file:///c:/Users/Asus/Desktop/Aegis_os/aosp-framework/patches/aosp_integration_blueprint.md):

1. **`frameworks/base/core/res/AndroidManifest.xml`:** Declare `ACCESS_AEGIS_SECURITY` and `MANAGE_AEGIS_SECURITY` (`signature|privileged`).
2. **`frameworks/base/core/java/android/content/Context.java`:** Add `@hide public static final String AEGIS_SECURITY_SERVICE = "aegis_security";`.
3. **`frameworks/base/core/java/android/app/SystemServiceRegistry.java`:** Register `CachedServiceFetcher<AegisSecurityManager>` under `Context.AEGIS_SECURITY_SERVICE`.
4. **`frameworks/base/services/java/com/android/server/SystemServer.java`:** Inside `startOtherServices()`, start `AegisSecurityService.class` via `mSystemServiceManager.startService(...)` wrapped in `try/catch` + `traceBegin`/`traceEnd`.

---

## Step 4: Wire Product Packages & SELinux Policies

1. Include `aegis_packages.mk` (from `vendor/aegis/prebuilt/aegis_packages.mk`) in your Cuttlefish product config (e.g., `device/google/cuttlefish/vsoc_x86_64/phone/aosp_cf.mk` — verify exact file in your branch).
2. Add the SELinux declarations from `aosp-framework/sepolicy/`:
   - `service.te` -> `type aegis_security_service, system_server_service, service_manager_type;`
   - `service_contexts` -> `aegis_security u:object_r:aegis_security_service:s0`
   - `file.te` -> `type aegis_model_file, file_type, system_file_type;`
   - `file_contexts` -> `/system/etc/aegis/models(/.*)? u:object_r:aegis_model_file:s0`
   - `system_server.te` & `priv_app.te` -> rules from `aosp-framework/sepolicy/aegis_security.te`

---

## Step 5: Incremental Build & Boot Cuttlefish

```bash
cd ~/aosp
source build/envsetup.sh
lunch aosp_cf_x86_64_phone-trunk_staging-userdebug
m
launch_cvd --daemon
```

---

## Step 6: Verify Genuine `system_server` Execution

Run the automated verification script:

```bash
bash ~/Aegis_os/scripts/verify_cuttlefish_aegis.sh
```

Expected verified indicators:
- `getenforce` returns `Enforcing`.
- `adb shell service list` includes `aegis_security: [android.security.aegis.IAegisSecurityService]`.
- `adb shell dumpsys aegis_security --json` returns `"status": "ACTIVE"` and `"boot_phase": "BOOT_COMPLETED"`.
- Zero `avc: denied` errors for `aegis` in `logcat`.
- Launching **AegisOS Security** (`AegisClient`) on Cuttlefish displays **`SYSTEM_SERVER MODE: Connected to AOSP aegis_security`** in green.
