package com.android.server.aegis;

import com.android.server.aegis.engine.AegisInferenceEngine;
import com.android.server.aegis.model.AegisAnalysisData;
import com.android.server.aegis.store.SecurityEventStore;

import java.io.PrintWriter;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Framework-agnostic coordinator for AegisSecurityService.
 * Encapsulates input validation, permission guard callbacks, bounded single-worker
 * inference execution, event history persistence, and diagnostics dumping.
 */
public final class AegisSecurityCore {
    public static final int MAX_URL_LENGTH = 2048;
    public static final int MAX_SMS_LENGTH = 4096;
    public static final int MAX_SENDER_LENGTH = 128;
    public static final int MAX_PACKAGE_NAME_LENGTH = 256;
    public static final long INFERENCE_TIMEOUT_MS = 2500L;

    public interface PermissionGate {
        void enforceAnalyzePermission(String methodName);

        void enforceManagePermission(String methodName);

        int getCallingUid();
    }

    public interface PackagePermissionProvider {
        Collection<String> getPermissionsForPackage(String packageName);
    }

    private final AegisInferenceEngine engine;
    private final SecurityEventStore eventStore;
    private final PermissionGate permissionGate;
    private final ExecutorService workerExecutor;

    public AegisSecurityCore(
            AegisInferenceEngine engine,
            SecurityEventStore eventStore,
            PermissionGate permissionGate) {
        this.engine = Objects.requireNonNull(engine, "engine");
        this.eventStore = Objects.requireNonNull(eventStore, "eventStore");
        this.permissionGate = Objects.requireNonNull(permissionGate, "permissionGate");
        this.workerExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "AegisSecurityWorker");
            t.setDaemon(true);
            return t;
        });
    }

    public AegisAnalysisData analyzeUrl(String url) {
        permissionGate.enforceAnalyzePermission("analyzeUrl");
        if (url == null || url.trim().isEmpty()) {
            throw new IllegalArgumentException("URL must not be null or empty");
        }
        String trimmed = url.trim();
        if (trimmed.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException("URL exceeds max length of " + MAX_URL_LENGTH);
        }
        int uid = permissionGate.getCallingUid();
        long now = System.currentTimeMillis();
        AegisAnalysisData result = runBounded(() -> engine.analyzeUrl(trimmed, uid, now));
        eventStore.record(result);
        return result;
    }

    public AegisAnalysisData analyzeSms(String sender, String messageBody) {
        permissionGate.enforceAnalyzePermission("analyzeSms");
        if (messageBody == null || messageBody.trim().isEmpty()) {
            throw new IllegalArgumentException("SMS messageBody must not be null or empty");
        }
        String trimmedBody = messageBody.trim();
        if (trimmedBody.length() > MAX_SMS_LENGTH) {
            throw new IllegalArgumentException("SMS messageBody exceeds max length of " + MAX_SMS_LENGTH);
        }
        String safeSender = sender == null ? "" : sender.trim();
        if (safeSender.length() > MAX_SENDER_LENGTH) {
            safeSender = safeSender.substring(0, MAX_SENDER_LENGTH);
        }
        final String finalSender = safeSender;
        int uid = permissionGate.getCallingUid();
        long now = System.currentTimeMillis();
        AegisAnalysisData result = runBounded(() -> engine.analyzeSms(finalSender, trimmedBody, uid, now));
        eventStore.record(result);
        return result;
    }

    public AegisAnalysisData analyzeApplication(String packageName, PackagePermissionProvider provider) {
        permissionGate.enforceAnalyzePermission("analyzeApplication");
        if (packageName == null || packageName.trim().isEmpty()) {
            throw new IllegalArgumentException("packageName must not be null or empty");
        }
        String trimmedPkg = packageName.trim();
        if (trimmedPkg.length() > MAX_PACKAGE_NAME_LENGTH) {
            throw new IllegalArgumentException("packageName exceeds max length");
        }
        Collection<String> permissions = provider.getPermissionsForPackage(trimmedPkg);
        int uid = permissionGate.getCallingUid();
        long now = System.currentTimeMillis();
        AegisAnalysisData result = runBounded(
                () -> engine.analyzeApplicationPermissions(trimmedPkg, permissions, uid, now));
        eventStore.record(result);
        return result;
    }

    public AegisAnalysisData analyzeApplicationPermissions(String packageName, Collection<String> permissions) {
        return analyzeApplication(packageName, ignored -> permissions);
    }

    public List<SecurityEventStore.StoredEvent> getRecentEvents(int maxCount) {
        permissionGate.enforceAnalyzePermission("getRecentEvents");
        int bounded = Math.max(1, Math.min(maxCount, SecurityEventStore.DEFAULT_MAX_EVENTS));
        return eventStore.getRecent(bounded);
    }

    public void clearEventHistory() {
        permissionGate.enforceManagePermission("clearEventHistory");
        eventStore.clear();
    }

    public String getServiceStatus() {
        permissionGate.enforceAnalyzePermission("getServiceStatus");
        return "AegisSecurityCore[model=" + AegisInferenceEngine.MODEL_VERSION
                + ", totalAnalyses=" + eventStore.getTotalAnalyses()
                + ", highRiskCount=" + eventStore.getHighRiskCount()
                + ", bufferedEvents=" + eventStore.getCurrentStoredCount() + "]";
    }

    public void dump(PrintWriter pw) {
        dump(pw, "UNKNOWN");
    }

    public void dump(PrintWriter pw, String bootPhase) {
        pw.println("AegisSecurityService Status: ACTIVE (" + AegisInferenceEngine.MODEL_VERSION
                + ", phase=" + bootPhase + ")");
        eventStore.dump(pw);
    }

    public void dumpJson(PrintWriter pw, String bootPhase) {
        eventStore.dumpJson(pw, AegisInferenceEngine.MODEL_VERSION, bootPhase);
    }

    public void shutdown() {
        workerExecutor.shutdownNow();
    }

    private <T> T runBounded(Callable<T> task) {
        Future<T> future = workerExecutor.submit(task);
        try {
            return future.get(INFERENCE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new IllegalStateException("Aegis inference timed out", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Aegis inference interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new IllegalStateException("Aegis inference failed", cause);
        }
    }
}
