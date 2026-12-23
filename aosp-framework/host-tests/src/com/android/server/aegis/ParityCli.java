package com.android.server.aegis;

import com.android.server.aegis.engine.AegisInferenceEngine;
import com.android.server.aegis.model.AegisAnalysisData;

import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Prints deterministic probabilities for cross-language verification from pytest. */
public final class ParityCli {
    public static void main(String[] args) throws Exception {
        AegisInferenceEngine engine = AegisInferenceEngine.fromDirectory(
                Paths.get("aosp-framework/services/core/resources/aegis_models"));
        String mode = args[0];
        if ("url".equals(mode)) {
            AegisAnalysisData d = engine.analyzeUrl(args[1], 1000, 0L);
            System.out.printf(Locale.ROOT, "%.12f%n", d.getProbability());
        } else if ("sms".equals(mode)) {
            AegisAnalysisData d = engine.analyzeSms("test", args[1], 1000, 0L);
            System.out.printf(Locale.ROOT, "%.12f%n", d.getProbability());
        } else if ("app".equals(mode)) {
            List<String> perms = args.length > 1 && !args[1].isEmpty()
                    ? Arrays.asList(args[1].split(","))
                    : Collections.emptyList();
            AegisAnalysisData d = engine.analyzeApplicationPermissions("com.test.app", perms, 1000, 0L);
            System.out.printf(Locale.ROOT, "%.12f%n", d.getProbability());
        }
    }
}
