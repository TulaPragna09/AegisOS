package android.security.aegis;

import android.content.Context;
import android.os.RemoteException;

import java.util.List;
import java.util.Objects;

/**
 * Framework manager API retrieved in AOSP via context.getSystemService(Context.AEGIS_SECURITY_SERVICE)
 * (or constructed directly over an IAegisSecurityService Binder handle during Plan B staging).
 *
 * <p>Marked {@code @hide} for AOSP framework Metalava API-check compatibility until explicitly
 * promoted to {@code @SystemApi} or public SDK API.
 *
 * @hide
 */
public final class AegisSecurityManager {
    public static final String SERVICE_NAME = "aegis_security";
    public static final String PERMISSION_ACCESS_AEGIS_SECURITY =
            "android.permission.ACCESS_AEGIS_SECURITY";
    public static final String PERMISSION_MANAGE_AEGIS_SECURITY =
            "android.permission.MANAGE_AEGIS_SECURITY";

    private final Context mContext;
    private final IAegisSecurityService mService;

    public AegisSecurityManager(Context context, IAegisSecurityService service) {
        this.mContext = context;
        this.mService = Objects.requireNonNull(service, "IAegisSecurityService must not be null");
    }

    public AegisRiskReport analyzeUrl(String url) {
        try {
            return mService.analyzeUrl(url);
        } catch (RemoteException e) {
            throw e.rethrowFromSystemServer();
        }
    }

    public AegisRiskReport analyzeSms(String sender, String messageBody) {
        try {
            return mService.analyzeSms(sender, messageBody);
        } catch (RemoteException e) {
            throw e.rethrowFromSystemServer();
        }
    }

    public AegisRiskReport analyzeApplication(String packageName) {
        try {
            return mService.analyzeApplication(packageName);
        } catch (RemoteException e) {
            throw e.rethrowFromSystemServer();
        }
    }

    public List<AegisSecurityEvent> getRecentEvents(int maxCount) {
        try {
            return mService.getRecentEvents(maxCount);
        } catch (RemoteException e) {
            throw e.rethrowFromSystemServer();
        }
    }

    public void clearEventHistory() {
        try {
            mService.clearEventHistory();
        } catch (RemoteException e) {
            throw e.rethrowFromSystemServer();
        }
    }

    public String getServiceStatus() {
        try {
            return mService.getServiceStatus();
        } catch (RemoteException e) {
            throw e.rethrowFromSystemServer();
        }
    }
}
