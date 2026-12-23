# AOSP Framework Integration Blueprint (Plan A)

> [!IMPORTANT]
> These integration snippets are **blueprints** prepared during Plan B.
> Exact line numbers, `Android.bp` module names, and `@SystemApi` / `@RequiresPermission` annotations **must be verified** inside the actual checked-out AOSP branch before applying.

## 1. `frameworks/base/core/res/AndroidManifest.xml`

Declare controlled permissions (never expose to untrusted apps without explicit authorization):

```xml
<!-- Allows authorized clients to invoke AegisSecurityService analysis APIs -->
<permission android:name="android.permission.ACCESS_AEGIS_SECURITY"
    android:protectionLevel="signature|privileged" />

<!-- Allows administrative operations such as clearing Aegis security history -->
<permission android:name="android.permission.MANAGE_AEGIS_SECURITY"
    android:protectionLevel="signature|privileged" />
```

## 2. `frameworks/base/core/java/android/content/Context.java`

```java
/**
 * Use with {@link #getSystemService(String)} to retrieve an
 * {@link android.security.aegis.AegisSecurityManager}.
 * @hide
 */
public static final String AEGIS_SECURITY_SERVICE = "aegis_security";
```

## 3. `frameworks/base/core/java/android/app/SystemServiceRegistry.java`

```java
registerService(Context.AEGIS_SECURITY_SERVICE, AegisSecurityManager.class,
        new CachedServiceFetcher<AegisSecurityManager>() {
            @Override
            public AegisSecurityManager createService(ContextImpl ctx)
                    throws ServiceNotFoundException {
                IBinder b = ServiceManager.getServiceOrThrow(Context.AEGIS_SECURITY_SERVICE);
                IAegisSecurityService service = IAegisSecurityService.Stub.asInterface(b);
                return new AegisSecurityManager(ctx.getOuterContext(), service);
            }
        });
```

## 4. `frameworks/base/services/java/com/android/server/SystemServer.java`

Inside `startOtherServices(TimingsTraceAndSlog t)`:

```java
t.traceBegin("StartAegisSecurityService");
try {
    mSystemServiceManager.startService(AegisSecurityService.class);
} catch (Throwable e) {
    reportWtf("starting AegisSecurityService", e);
}
t.traceEnd();
```

## 5. System Model Assets (`Android.bp` in `frameworks/base/services/core` or `prebuilt_etc`)

Install the exported JSON bundles (`url_phishing_model.json`, `sms_phishing_model.json`, `app_risk_model.json`) into `/system/etc/aegis/models/` using `prebuilt_etc` modules in `Android.bp`, and grant `privapp-permissions` for `com.aegis.client` in `frameworks/base/data/etc/privapp-permissions-platform.xml`.
