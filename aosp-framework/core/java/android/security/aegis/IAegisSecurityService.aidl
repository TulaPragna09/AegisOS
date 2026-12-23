package android.security.aegis;

import android.security.aegis.AegisRiskReport;
import android.security.aegis.AegisSecurityEvent;

/**
 * Binder IPC interface between authorized clients (via AegisSecurityManager)
 * and AegisSecurityService running inside system_server.
 */
interface IAegisSecurityService {
    AegisRiskReport analyzeUrl(String url);
    AegisRiskReport analyzeSms(String sender, String messageBody);
    AegisRiskReport analyzeApplication(String packageName);
    List<AegisSecurityEvent> getRecentEvents(int maxCount);
    void clearEventHistory();
    String getServiceStatus();
}
