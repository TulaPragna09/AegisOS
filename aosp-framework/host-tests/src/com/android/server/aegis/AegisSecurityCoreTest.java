package com.android.server.aegis;

import com.android.server.aegis.engine.AegisInferenceEngine;
import com.android.server.aegis.engine.MiniJson;
import com.android.server.aegis.engine.SmsFeatureExtractor;
import com.android.server.aegis.engine.UrlFeatureExtractor;
import com.android.server.aegis.model.AegisAnalysisData;
import com.android.server.aegis.model.AnalysisType;
import com.android.server.aegis.model.RiskLevel;
import com.android.server.aegis.store.SecurityEventStore;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Automated host-JVM verification suite for AegisSecurityCore, AegisInferenceEngine,
 * feature extractors, permission enforcement, bounded history, and diagnostics dump.
 */
public final class AegisSecurityCoreTest {
    private static int passed = 0;

    private static final class TogglePermissionGate implements AegisSecurityCore.PermissionGate {
        boolean allowAnalyze = true;
        boolean allowManage = true;
        int callerUid = 10123;

        @Override
        public void enforceAnalyzePermission(String methodName) {
            if (!allowAnalyze) {
                throw new SecurityException("Missing ACCESS_AEGIS_SECURITY for " + methodName);
            }
        }

        @Override
        public void enforceManagePermission(String methodName) {
            if (!allowManage) {
                throw new SecurityException("Missing MANAGE_AEGIS_SECURITY for " + methodName);
            }
        }

        @Override
        public int getCallingUid() {
            return callerUid;
        }
    }

    public static void main(String[] args) throws Exception {
        Path modelDir = Paths.get("aosp-framework/services/core/resources/aegis_models");
        AegisInferenceEngine engine = AegisInferenceEngine.fromDirectory(modelDir);

        testMiniJsonParsing();
        testUrlFeatureExtraction();
        testSmsFeatureExtraction();
        testUrlInferenceAndExplanations(engine);
        testSmsInferenceAndExplanations(engine);
        testAppPermissionRiskInference(engine);
        testPermissionEnforcement(engine);
        testInputValidation(engine);
        testBoundedHistoryAndDump(engine);
        testDumpJsonAndConcurrentInference(engine);
        testInferenceLatency(engine);

        System.out.println("ALL_JAVA_HOST_TESTS_PASSED=" + passed);
    }

    private static void testMiniJsonParsing() {
        Map<String, Object> obj = MiniJson.parseObject("{\"a\":1.5,\"b\":[true,false,null,\"hi\\n\"]}");
        assertEquals(1.5, ((Number) obj.get("a")).doubleValue(), 1e-9, "MiniJson double");
        List<?> arr = (List<?>) obj.get("b");
        assertTrue(arr.size() == 4 && Boolean.TRUE.equals(arr.get(0)), "MiniJson array");
        pass("testMiniJsonParsing");
    }

    private static void testUrlFeatureExtraction() {
        double[] f = UrlFeatureExtractor.extract("http://192.168.1.10:8080/login/verify?user=a@b");
        assertTrue(f.length == UrlFeatureExtractor.FEATURE_NAMES.size(), "URL feature count");
        assertEquals(1.0, f[5], 1e-9, "is_http");
        assertEquals(0.0, f[4], 1e-9, "is_https");
        assertEquals(1.0, f[6], 1e-9, "has_ip_host");
        assertEquals(1.0, f[7], 1e-9, "has_at_symbol");
        assertEquals(1.0, f[22], 1e-9, "has_non_standard_port");
        assertTrue(f[19] >= 2.0, "suspicious_token_count >= 2");
        pass("testUrlFeatureExtraction");
    }

    private static void testSmsFeatureExtraction() {
        String sms = "URGENT! Your bank account is suspended. Verify at http://bit.ly/fake123 or call 889900!";
        List<String> tokens = SmsFeatureExtractor.tokenize(sms);
        assertTrue(tokens.contains("urgent"), "unigram urgent");
        assertTrue(tokens.contains("bank account"), "bigram bank account");
        double[] st = SmsFeatureExtractor.extractStructuralFeatures(sms);
        assertEquals(1.0, st[5], 1e-9, "has_url");
        assertEquals(1.0, st[6], 1e-9, "has_phone_or_shortcode");
        assertTrue(st[7] >= 3.0, "urgency_keyword_count");
        pass("testSmsFeatureExtraction");
    }

    private static void testUrlInferenceAndExplanations(AegisInferenceEngine engine) {
        AegisSecurityCore core = new AegisSecurityCore(engine, new SecurityEventStore(), new TogglePermissionGate());
        try {
            AegisAnalysisData safe = core.analyzeUrl("https://www.wikipedia.org");
            AegisAnalysisData phish = core.analyzeUrl(
                    "http://secure-login-verify.account-update.ru/paypal/signin?id=12345");
            assertTrue(safe.getAnalysisType() == AnalysisType.URL, "URL type");
            assertTrue(phish.getProbability() > safe.getProbability(), "phish > safe");
            assertTrue(phish.getRiskScore() >= 65, "phish score high");
            assertTrue(safe.getRiskScore() < 40, "safe score low");
            assertTrue(!phish.getReasons().isEmpty(), "reasons populated");
            assertTrue(!phish.getRecommendations().isEmpty(), "recommendations populated");
        } finally {
            core.shutdown();
        }
        pass("testUrlInferenceAndExplanations");
    }

    private static void testSmsInferenceAndExplanations(AegisInferenceEngine engine) {
        AegisSecurityCore core = new AegisSecurityCore(engine, new SecurityEventStore(), new TogglePermissionGate());
        try {
            AegisAnalysisData benign = core.analyzeSms(
                    "Alice", "Hey, are we still meeting at the library at 3pm for our project review?");
            AegisAnalysisData spam = core.analyzeSms(
                    "VK-ALERT", "URGENT! Your bank account is suspended. Verify now at http://bit.ly/fake123 or call 889900");
            assertTrue(spam.getAnalysisType() == AnalysisType.SMS, "SMS type");
            assertTrue(spam.getProbability() > benign.getProbability(), "spam > benign");
            assertTrue(spam.getRiskScore() >= 65, "spam score >= 65");
            assertTrue(benign.getRiskScore() < 35, "benign score < 35");
        } finally {
            core.shutdown();
        }
        pass("testSmsInferenceAndExplanations");
    }

    private static void testAppPermissionRiskInference(AegisInferenceEngine engine) {
        AegisSecurityCore core = new AegisSecurityCore(engine, new SecurityEventStore(), new TogglePermissionGate());
        try {
            AegisAnalysisData low = core.analyzeApplicationPermissions(
                    "com.example.notes", Collections.singletonList("android.permission.INTERNET"));
            AegisAnalysisData high = core.analyzeApplicationPermissions(
                    "com.example.suspicious",
                    Arrays.asList(
                            "android.permission.READ_SMS",
                            "android.permission.RECEIVE_SMS",
                            "android.permission.SEND_SMS",
                            "android.permission.RECEIVE_BOOT_COMPLETED",
                            "android.permission.READ_CONTACTS",
                            "android.permission.READ_PHONE_STATE",
                            "android.permission.INTERNET",
                            "android.permission.SYSTEM_ALERT_WINDOW"));
            assertTrue(high.getAnalysisType() == AnalysisType.APPLICATION, "APP type");
            assertTrue(high.getProbability() > low.getProbability(), "high > low");
            assertTrue(high.getRiskScore() >= 65, "high risk app score >= 65");
        } finally {
            core.shutdown();
        }
        pass("testAppPermissionRiskInference");
    }

    private static void testPermissionEnforcement(AegisInferenceEngine engine) {
        TogglePermissionGate gate = new TogglePermissionGate();
        AegisSecurityCore core = new AegisSecurityCore(engine, new SecurityEventStore(), gate);
        try {
            gate.allowAnalyze = false;
            assertThrowsSecurityException(() -> core.analyzeUrl("https://example.com"), "analyzeUrl");
            assertThrowsSecurityException(() -> core.analyzeSms("123", "hello"), "analyzeSms");
            assertThrowsSecurityException(() -> core.analyzeApplicationPermissions("pkg", Collections.emptyList()), "analyzeApp");
            assertThrowsSecurityException(() -> core.getRecentEvents(5), "getRecentEvents");
            assertThrowsSecurityException(core::getServiceStatus, "getServiceStatus");

            gate.allowAnalyze = true;
            gate.allowManage = false;
            assertThrowsSecurityException(core::clearEventHistory, "clearEventHistory");
        } finally {
            core.shutdown();
        }
        pass("testPermissionEnforcement");
    }

    private static void testInputValidation(AegisInferenceEngine engine) {
        AegisSecurityCore core = new AegisSecurityCore(engine, new SecurityEventStore(), new TogglePermissionGate());
        try {
            assertThrowsIllegalArgument(() -> core.analyzeUrl("   "), "blank URL");
            assertThrowsIllegalArgument(() -> core.analyzeSms("123", ""), "empty SMS");
            assertThrowsIllegalArgument(() -> core.analyzeApplicationPermissions("", Collections.emptyList()), "empty pkg");
            StringBuilder longUrl = new StringBuilder("https://example.com/");
            for (int i = 0; i < 2100; i++) {
                longUrl.append('a');
            }
            assertThrowsIllegalArgument(() -> core.analyzeUrl(longUrl.toString()), "oversize URL");
        } finally {
            core.shutdown();
        }
        pass("testInputValidation");
    }

    private static void testBoundedHistoryAndDump(AegisInferenceEngine engine) {
        SecurityEventStore store = new SecurityEventStore(3);
        AegisSecurityCore core = new AegisSecurityCore(engine, store, new TogglePermissionGate());
        try {
            core.analyzeUrl("https://one.example.org");
            core.analyzeUrl("https://two.example.org");
            core.analyzeUrl("https://three.example.org");
            core.analyzeUrl("https://four.example.org");

            List<SecurityEventStore.StoredEvent> recent = core.getRecentEvents(10);
            assertTrue(recent.size() == 3, "bounded store size == 3");
            assertTrue(recent.get(0).data.getTargetSummary().contains("four.example.org"), "most recent first");
            assertTrue(store.getTotalAnalyses() == 4, "total analyses == 4");

            StringWriter sw = new StringWriter();
            core.dump(new PrintWriter(sw), "BOOT_COMPLETED");
            String dumpText = sw.toString();
            assertTrue(dumpText.contains("AegisSecurityService Status: ACTIVE"), "dump header");
            assertTrue(dumpText.contains("phase=BOOT_COMPLETED"), "dump boot phase");
            assertTrue(dumpText.contains("Total analyses run: 4"), "dump counter");

            core.clearEventHistory();
            assertTrue(store.getCurrentStoredCount() == 0, "cleared buffer");
        } finally {
            core.shutdown();
        }
        pass("testBoundedHistoryAndDump");
    }

    private static void testDumpJsonAndConcurrentInference(AegisInferenceEngine engine) throws Exception {
        SecurityEventStore store = new SecurityEventStore(10);
        AegisSecurityCore core = new AegisSecurityCore(engine, store, new TogglePermissionGate());
        try {
            Thread t1 = new Thread(() -> core.analyzeUrl("https://www.wikipedia.org"));
            Thread t2 = new Thread(() -> core.analyzeSms("Bank", "URGENT verify account at http://bit.ly/123"));
            Thread t3 = new Thread(() -> core.analyzeApplication(
                    "com.example.test",
                    pkg -> Arrays.asList("android.permission.INTERNET", "android.permission.READ_SMS")));
            t1.start();
            t2.start();
            t3.start();
            t1.join(3000);
            t2.join(3000);
            t3.join(3000);

            assertTrue(store.getTotalAnalyses() == 3, "concurrent 3 analyses recorded");
            StringWriter sw = new StringWriter();
            core.dumpJson(new PrintWriter(sw), "BOOT_COMPLETED");
            String json = sw.toString();
            Map<String, Object> parsed = MiniJson.parseObject(json);
            assertTrue("ACTIVE".equals(parsed.get("status")), "json status ACTIVE");
            assertTrue("BOOT_COMPLETED".equals(parsed.get("boot_phase")), "json boot_phase");
            assertEquals(3.0, ((Number) parsed.get("total_analyses")).doubleValue(), 1e-9, "json total_analyses");
        } finally {
            core.shutdown();
        }
        pass("testDumpJsonAndConcurrentInference");
    }

    private static void testInferenceLatency(AegisInferenceEngine engine) {
        long t0 = System.nanoTime();
        for (int i = 0; i < 100; i++) {
            engine.analyzeUrl("https://login-check.example.com/auth?id=" + i, 1000, i);
        }
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        System.out.println("Benchmark: 100 URL inferences in " + elapsedMs + " ms");
        assertTrue(elapsedMs < 3000, "100 inferences < 3s");
        pass("testInferenceLatency");
    }

    private static void pass(String name) {
        passed++;
        System.out.println("[PASS] " + name);
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("Assertion failed: " + msg);
        }
    }

    private static void assertEquals(double expected, double actual, double tol, String msg) {
        if (Math.abs(expected - actual) > tol) {
            throw new AssertionError(msg + " expected=" + expected + " actual=" + actual);
        }
    }

    private static void assertThrowsSecurityException(Runnable r, String label) {
        try {
            r.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected SecurityException for " + label);
    }

    private static void assertThrowsIllegalArgument(Runnable r, String label) {
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalArgumentException for " + label);
    }
}
