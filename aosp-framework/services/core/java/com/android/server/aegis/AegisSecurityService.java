package com.android.server.aegis;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.security.aegis.AegisRiskReport;
import android.security.aegis.AegisSecurityEvent;
import android.security.aegis.AegisSecurityManager;
import android.security.aegis.IAegisSecurityService;
import android.util.Slog;

import com.android.server.SystemService;
import com.android.server.aegis.engine.AegisInferenceEngine;
import com.android.server.aegis.model.AegisAnalysisData;
import com.android.server.aegis.store.SecurityEventStore;

import java.io.FileDescriptor;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Genuine AOSP system_server implementation of AegisSecurityService.
 *
 * Integration target (Plan A):
 *   frameworks/base/services/core/java/com/android/server/aegis/AegisSecurityService.java
 * Registered in SystemServer.java via:
 *   mSystemServiceManager.startService(AegisSecurityService.class);
 */
public final class AegisSecurityService extends SystemService {
    private static final String TAG = "AegisSecurityService";
    private static final Path SYSTEM_MODEL_DIR = Paths.get("/system/etc/aegis/models");

    private final Context mContext;
    private volatile AegisSecurityCore mCore;
    private volatile String mBootPhase = "STARTING";
    private volatile String mInitError;

    public AegisSecurityService(Context context) {
        super(context);
        this.mContext = context;
    }

    @Override
    public void onStart() {
        try {
            AegisInferenceEngine engine = loadEngine();
            SecurityEventStore store = new SecurityEventStore();
            mCore = new AegisSecurityCore(engine, store, new AndroidPermissionGate(mContext));
            mInitError = null;
            Slog.i(TAG, "Initialized AegisSecurityService inference engine");
        } catch (Throwable t) {
            mInitError = t.getClass().getSimpleName() + ": " + t.getMessage();
            Slog.e(TAG, "AegisSecurityService failed model initialization; keeping system_server safe", t);
        }
        publishBinderService(AegisSecurityManager.SERVICE_NAME, mBinderService);
        Slog.i(TAG, "Published Binder service: " + AegisSecurityManager.SERVICE_NAME);
    }

    @Override
    public void onBootPhase(int phase) {
        if (phase == PHASE_SYSTEM_SERVICES_READY) {
            mBootPhase = "SYSTEM_SERVICES_READY";
            Slog.i(TAG, "AegisSecurityService phase: SYSTEM_SERVICES_READY");
        } else if (phase == PHASE_BOOT_COMPLETED) {
            mBootPhase = "BOOT_COMPLETED";
            Slog.i(TAG, "AegisSecurityService phase: BOOT_COMPLETED");
        }
    }

    private static AegisInferenceEngine loadEngine() throws IOException {
        if (Files.isDirectory(SYSTEM_MODEL_DIR)) {
            return AegisInferenceEngine.fromDirectory(SYSTEM_MODEL_DIR);
        }
        return AegisInferenceEngine.fromClasspath();
    }

    private final IAegisSecurityService.Stub mBinderService = new IAegisSecurityService.Stub() {
        @Override
        public AegisRiskReport analyzeUrl(String url) {
            ensureInitialized();
            return toParcelableReport(mCore.analyzeUrl(url));
        }

        @Override
        public AegisRiskReport analyzeSms(String sender, String messageBody) {
            ensureInitialized();
            return toParcelableReport(mCore.analyzeSms(sender, messageBody));
        }

        @Override
        public AegisRiskReport analyzeApplication(String packageName) {
            ensureInitialized();
            return toParcelableReport(mCore.analyzeApplication(
                    packageName, AegisSecurityService.this::resolvePackagePermissions));
        }

        @Override
        public List<AegisSecurityEvent> getRecentEvents(int maxCount) {
            ensureInitialized();
            List<SecurityEventStore.StoredEvent> stored = mCore.getRecentEvents(maxCount);
            List<AegisSecurityEvent> out = new ArrayList<>(stored.size());
            for (SecurityEventStore.StoredEvent item : stored) {
                AegisAnalysisData d = item.data;
                String reason = d.getReasons().isEmpty() ? "" : d.getReasons().get(0);
                out.add(new AegisSecurityEvent(
                        item.eventId,
                        d.getAnalysisType().name(),
                        d.getTargetSummary(),
                        d.getRiskScore(),
                        d.getRiskLevel().name(),
                        reason,
                        d.getTimestampMs(),
                        d.getCallerUid()));
            }
            return out;
        }

        @Override
        public void clearEventHistory() {
            ensureInitialized();
            mCore.clearEventHistory();
        }

        @Override
        public String getServiceStatus() {
            ensureInitialized();
            return mCore.getServiceStatus() + " [phase=" + mBootPhase + "]";
        }

        @Override
        protected void dump(FileDescriptor fd, PrintWriter pw, String[] args) {
            if (mContext.checkCallingOrSelfPermission(android.Manifest.permission.DUMP)
                    != PackageManager.PERMISSION_GRANTED) {
                pw.println("Permission Denial: can't dump aegis_security without DUMP permission");
                return;
            }
            boolean jsonMode = args != null && args.length > 0 && "--json".equals(args[0]);
            if (mCore == null) {
                if (jsonMode) {
                    pw.println("{\"status\": \"INITIALIZATION_FAILED\", \"boot_phase\": \""
                            + mBootPhase + "\", \"error\": \"" + String.valueOf(mInitError) + "\"}");
                } else {
                    pw.println("AegisSecurityService Status: NOT INITIALIZED (phase="
                            + mBootPhase + ", error=" + mInitError + ")");
                }
                return;
            }
            if (jsonMode) {
                mCore.dumpJson(pw, mBootPhase);
            } else {
                mCore.dump(pw, mBootPhase);
            }
        }
    };

    private List<String> resolvePackagePermissions(String packageName) {
        if (packageName == null || packageName.trim().isEmpty()) {
            throw new IllegalArgumentException("packageName must not be empty");
        }
        long identity = Binder.clearCallingIdentity();
        try {
            PackageManager pm = mContext.getPackageManager();
            PackageInfo pkgInfo = pm.getPackageInfo(
                    packageName.trim(), PackageManager.GET_PERMISSIONS);
            if (pkgInfo.requestedPermissions == null) {
                return Collections.emptyList();
            }
            return Arrays.asList(pkgInfo.requestedPermissions);
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalArgumentException("Package not found: " + packageName, e);
        } finally {
            Binder.restoreCallingIdentity(identity);
        }
    }

    private void ensureInitialized() {
        if (mCore == null) {
            throw new IllegalStateException("AegisSecurityService is not initialized: " + mInitError);
        }
    }

    private static AegisRiskReport toParcelableReport(AegisAnalysisData d) {
        return new AegisRiskReport(
                d.getAnalysisType().name(),
                d.getTargetSummary(),
                d.getRiskScore(),
                d.getProbability(),
                d.getRiskLevel().name(),
                d.getReasons(),
                d.getRecommendations(),
                d.getTimestampMs(),
                d.getModelVersion());
    }

    private static final class AndroidPermissionGate implements AegisSecurityCore.PermissionGate {
        private final Context context;

        AndroidPermissionGate(Context context) {
            this.context = context;
        }

        @Override
        public void enforceAnalyzePermission(String methodName) {
            context.enforceCallingOrSelfPermission(
                    AegisSecurityManager.PERMISSION_ACCESS_AEGIS_SECURITY,
                    "Caller lacks ACCESS_AEGIS_SECURITY for " + methodName);
        }

        @Override
        public void enforceManagePermission(String methodName) {
            context.enforceCallingOrSelfPermission(
                    AegisSecurityManager.PERMISSION_MANAGE_AEGIS_SECURITY,
                    "Caller lacks MANAGE_AEGIS_SECURITY for " + methodName);
        }

        @Override
        public int getCallingUid() {
            return Binder.getCallingUid();
        }
    }
}
