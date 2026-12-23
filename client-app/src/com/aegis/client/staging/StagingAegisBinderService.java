package com.aegis.client.staging;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.os.Binder;
import android.os.IBinder;
import android.security.aegis.AegisRiskReport;
import android.security.aegis.AegisSecurityEvent;
import android.security.aegis.AegisSecurityManager;
import android.security.aegis.IAegisSecurityService;
import android.util.Log;

import com.android.server.aegis.AegisSecurityCore;
import com.android.server.aegis.engine.AegisInferenceEngine;
import com.android.server.aegis.model.AegisAnalysisData;
import com.android.server.aegis.store.SecurityEventStore;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * PLAN B ONLY — Pre-AOSP Local Binder Staging Service.
 *
 * Runs in a separate Android process (:aegis_staging) so AegisClient tests real
 * cross-process Binder IPC, Parcelable serialization, permission checks, and the
 * exact AegisSecurityCore + AegisInferenceEngine logic prior to Plan A AOSP compilation.
 *
 * IMPORTANT: This is NOT system_server. In Plan A, AegisSecurityService runs inside
 * system_server and this staging service is removed.
 */
public final class StagingAegisBinderService extends Service {
    private static final String TAG = "AegisStagingService";

    private AegisSecurityCore mCore;
    private long mModelLoadMs;

    @Override
    public void onCreate() {
        super.onCreate();
        long t0 = System.nanoTime();
        try {
            AssetManager assets = getAssets();
            try (InputStream urlIn = assets.open("aegis_models/url_phishing_model.json");
                 InputStream smsIn = assets.open("aegis_models/sms_phishing_model.json");
                 InputStream appIn = assets.open("aegis_models/app_risk_model.json")) {
                AegisInferenceEngine engine = AegisInferenceEngine.fromStreams(urlIn, smsIn, appIn);
                mCore = new AegisSecurityCore(
                        engine,
                        new SecurityEventStore(),
                        new LocalPermissionGate(this));
                mModelLoadMs = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
                Log.i(TAG, "Initialized Plan B staging Binder service in :aegis_staging pid="
                        + android.os.Process.myPid() + " loadMs=" + mModelLoadMs);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load Aegis ML model assets", e);
        }
    }

    @Override
    public void onDestroy() {
        if (mCore != null) {
            mCore.shutdown();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return mBinder;
    }

    private final IAegisSecurityService.Stub mBinder = new IAegisSecurityService.Stub() {
        @Override
        public AegisRiskReport analyzeUrl(String url) {
            return toReport(mCore.analyzeUrl(url));
        }

        @Override
        public AegisRiskReport analyzeSms(String sender, String messageBody) {
            return toReport(mCore.analyzeSms(sender, messageBody));
        }

        @Override
        public AegisRiskReport analyzeApplication(String packageName) {
            return toReport(mCore.analyzeApplication(
                    packageName, StagingAegisBinderService.this::resolvePackagePermissions));
        }

        @Override
        public List<AegisSecurityEvent> getRecentEvents(int maxCount) {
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
            mCore.clearEventHistory();
        }

        @Override
        public String getServiceStatus() {
            return "[PLAN B STAGING pid=" + android.os.Process.myPid()
                    + " load=" + mModelLoadMs + "ms] " + mCore.getServiceStatus();
        }
    };

    private List<String> resolvePackagePermissions(String packageName) {
        if (packageName == null || packageName.trim().isEmpty()) {
            throw new IllegalArgumentException("packageName must not be empty");
        }
        long identity = Binder.clearCallingIdentity();
        try {
            PackageInfo pkgInfo = getPackageManager().getPackageInfo(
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

    private static AegisRiskReport toReport(AegisAnalysisData d) {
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

    private static final class LocalPermissionGate implements AegisSecurityCore.PermissionGate {
        private final Context context;

        LocalPermissionGate(Context context) {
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
