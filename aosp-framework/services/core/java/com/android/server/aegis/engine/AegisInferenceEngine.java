package com.android.server.aegis.engine;

import com.android.server.aegis.model.AegisAnalysisData;
import com.android.server.aegis.model.AnalysisType;
import com.android.server.aegis.model.RiskLevel;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Local deterministic AI/ML inference engine for AegisSecurityService.
 * Executes exported MLP and TF-IDF Logistic Regression weight bundles in pure Java
 * with zero external libraries and zero network dependencies.
 */
public final class AegisInferenceEngine {
    public static final String MODEL_VERSION = "aegis-ml-v1";

    private static final class DenseLayer {
        final double[][] weights;
        final double[] biases;
        final boolean relu;

        DenseLayer(double[][] weights, double[] biases, boolean relu) {
            this.weights = weights;
            this.biases = biases;
            this.relu = relu;
        }
    }

    private static final class MlpModel {
        final List<String> featureNames;
        final double[] scalerMean;
        final double[] scalerScale;
        final List<DenseLayer> layers;
        final double[] linearExplainerWeights;

        MlpModel(
                List<String> featureNames,
                double[] scalerMean,
                double[] scalerScale,
                List<DenseLayer> layers,
                double[] linearExplainerWeights) {
            this.featureNames = featureNames;
            this.scalerMean = scalerMean;
            this.scalerScale = scalerScale;
            this.layers = layers;
            this.linearExplainerWeights = linearExplainerWeights;
        }

        double predictProbability(double[] rawFeatures) {
            double[] act = new double[rawFeatures.length];
            for (int i = 0; i < rawFeatures.length; i++) {
                act[i] = (rawFeatures[i] - scalerMean[i]) / scalerScale[i];
            }
            for (DenseLayer layer : layers) {
                int outDim = layer.biases.length;
                double[] next = new double[outDim];
                for (int j = 0; j < outDim; j++) {
                    double sum = layer.biases[j];
                    for (int i = 0; i < act.length; i++) {
                        sum += act[i] * layer.weights[i][j];
                    }
                    if (layer.relu) {
                        next[j] = Math.max(0.0, sum);
                    } else {
                        double clipped = Math.max(-40.0, Math.min(40.0, sum));
                        next[j] = 1.0 / (1.0 + Math.exp(-clipped));
                    }
                }
                act = next;
            }
            return act[0];
        }
    }

    private static final class VocabTerm {
        final double idf;
        final double weight;

        VocabTerm(double idf, double weight) {
            this.idf = idf;
            this.weight = weight;
        }
    }

    private static final class SmsModel {
        final double intercept;
        final double[] scalerMean;
        final double[] scalerScale;
        final double[] structuralWeights;
        final Map<String, VocabTerm> vocab;

        SmsModel(
                double intercept,
                double[] scalerMean,
                double[] scalerScale,
                double[] structuralWeights,
                Map<String, VocabTerm> vocab) {
            this.intercept = intercept;
            this.scalerMean = scalerMean;
            this.scalerScale = scalerScale;
            this.structuralWeights = structuralWeights;
            this.vocab = vocab;
        }
    }

    private final MlpModel urlModel;
    private final SmsModel smsModel;
    private final MlpModel appRiskModel;
    private final Map<String, Integer> appPermissionIndex;

    private AegisInferenceEngine(MlpModel urlModel, SmsModel smsModel, MlpModel appRiskModel) {
        this.urlModel = urlModel;
        this.smsModel = smsModel;
        this.appRiskModel = appRiskModel;
        this.appPermissionIndex = new HashMap<>();
        for (int i = 0; i < appRiskModel.featureNames.size(); i++) {
            this.appPermissionIndex.put(appRiskModel.featureNames.get(i), i);
        }
    }

    public static AegisInferenceEngine fromClasspath() throws IOException {
        try (InputStream urlIn = openResource("/aegis_models/url_phishing_model.json");
             InputStream smsIn = openResource("/aegis_models/sms_phishing_model.json");
             InputStream appIn = openResource("/aegis_models/app_risk_model.json")) {
            return fromStreams(urlIn, smsIn, appIn);
        }
    }

    public static AegisInferenceEngine fromDirectory(Path modelDir) throws IOException {
        try (InputStream urlIn = Files.newInputStream(modelDir.resolve("url_phishing_model.json"));
             InputStream smsIn = Files.newInputStream(modelDir.resolve("sms_phishing_model.json"));
             InputStream appIn = Files.newInputStream(modelDir.resolve("app_risk_model.json"))) {
            return fromStreams(urlIn, smsIn, appIn);
        }
    }

    public static AegisInferenceEngine fromStreams(
            InputStream urlStream, InputStream smsStream, InputStream appStream) throws IOException {
        MlpModel url = parseMlpModel(readUtf8(urlStream));
        SmsModel sms = parseSmsModel(readUtf8(smsStream));
        MlpModel app = parseMlpModel(readUtf8(appStream));
        return new AegisInferenceEngine(url, sms, app);
    }

    public AegisAnalysisData analyzeUrl(String rawUrl, int callerUid, long timestampMs) {
        String url = rawUrl == null ? "" : rawUrl.trim();
        double[] features = UrlFeatureExtractor.extract(url);
        double prob = urlModel.predictProbability(features);
        int score = toScore(prob);
        RiskLevel level = RiskLevel.fromScore(score);

        List<String> reasons = buildUrlReasons(url, features, prob);
        List<String> recs = buildUrlRecommendations(level, features);
        String summary = summarizeUrl(url);

        return new AegisAnalysisData(
                AnalysisType.URL,
                summary,
                score,
                prob,
                level,
                reasons,
                recs,
                timestampMs,
                MODEL_VERSION,
                callerUid
        );
    }

    public AegisAnalysisData analyzeSms(String sender, String messageBody, int callerUid, long timestampMs) {
        String body = messageBody == null ? "" : messageBody.trim();
        List<String> tokens = SmsFeatureExtractor.tokenize(body);
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String tok : tokens) {
            if (smsModel.vocab.containsKey(tok)) {
                counts.put(tok, counts.getOrDefault(tok, 0) + 1);
            }
        }

        Map<String, Double> weighted = new LinkedHashMap<>();
        double sqNorm = 0.0;
        for (Map.Entry<String, Integer> e : counts.entrySet()) {
            VocabTerm vt = smsModel.vocab.get(e.getKey());
            double val = (1.0 + Math.log(e.getValue())) * vt.idf;
            weighted.put(e.getKey(), val);
            sqNorm += val * val;
        }
        double norm = sqNorm > 0.0 ? Math.sqrt(sqNorm) : 1.0;

        double logit = smsModel.intercept;
        List<Map.Entry<String, Double>> tokenContribs = new ArrayList<>();
        for (Map.Entry<String, Double> e : weighted.entrySet()) {
            VocabTerm vt = smsModel.vocab.get(e.getKey());
            double contrib = (e.getValue() / norm) * vt.weight;
            logit += contrib;
            if (contrib > 0.15 && !isCommonStopword(e.getKey())) {
                tokenContribs.add(Map.entry(e.getKey(), contrib));
            }
        }

        double[] struct = SmsFeatureExtractor.extractStructuralFeatures(body);
        for (int i = 0; i < struct.length; i++) {
            double std = (struct[i] - smsModel.scalerMean[i]) / smsModel.scalerScale[i];
            logit += std * smsModel.structuralWeights[i];
        }

        double clipped = Math.max(-40.0, Math.min(40.0, logit));
        double prob = 1.0 / (1.0 + Math.exp(-clipped));
        int score = toScore(prob);
        RiskLevel level = RiskLevel.fromScore(score);

        tokenContribs.sort(Comparator.comparingDouble((Map.Entry<String, Double> e) -> e.getValue()).reversed());
        List<String> reasons = buildSmsReasons(body, struct, tokenContribs, level, prob);
        List<String> recs = buildSmsRecommendations(level, struct);
        String senderLabel = (sender == null || sender.trim().isEmpty()) ? "unknown-sender" : sender.trim();
        String summary = "SMS from " + senderLabel + " (" + body.length() + " chars)";

        return new AegisAnalysisData(
                AnalysisType.SMS,
                summary,
                score,
                prob,
                level,
                reasons,
                recs,
                timestampMs,
                MODEL_VERSION,
                callerUid
        );
    }

    public AegisAnalysisData analyzeApplicationPermissions(
            String packageName,
            Collection<String> requestedPermissions,
            int callerUid,
            long timestampMs) {
        double[] vec = new double[appRiskModel.featureNames.size()];
        Set<String> matchedRiskPerms = new HashSet<>();
        List<String> allMatched = new ArrayList<>();

        if (requestedPermissions != null) {
            for (String perm : requestedPermissions) {
                if (perm == null) {
                    continue;
                }
                Integer idx = appPermissionIndex.get(perm.trim());
                if (idx != null && vec[idx] == 0.0) {
                    vec[idx] = 1.0;
                    allMatched.add(perm.trim());
                }
            }
        }

        double prob = appRiskModel.predictProbability(vec);
        int score = toScore(prob);
        RiskLevel level = RiskLevel.fromScore(score);

        List<Map.Entry<String, Double>> permContribs = new ArrayList<>();
        for (String perm : allMatched) {
            Integer idx = appPermissionIndex.get(perm);
            if (idx != null) {
                double weight = appRiskModel.linearExplainerWeights[idx];
                if (weight > 0.15) {
                    permContribs.add(Map.entry(perm, weight));
                    matchedRiskPerms.add(perm);
                }
            }
        }
        permContribs.sort(Comparator.comparingDouble((Map.Entry<String, Double> e) -> e.getValue()).reversed());

        List<String> reasons = buildAppReasons(allMatched.size(), matchedRiskPerms.size(), permContribs, prob);
        List<String> recs = buildAppRecommendations(level, matchedRiskPerms);
        String summary = packageName + " (" + allMatched.size() + " modeled permissions)";

        return new AegisAnalysisData(
                AnalysisType.APPLICATION,
                summary,
                score,
                prob,
                level,
                reasons,
                recs,
                timestampMs,
                MODEL_VERSION,
                callerUid
        );
    }

    private static List<String> buildUrlReasons(String url, double[] f, double prob) {
        List<String> reasons = new ArrayList<>();
        if (f[5] > 0.5) {
            reasons.add("Uses unencrypted HTTP instead of HTTPS.");
        }
        if (f[6] > 0.5) {
            reasons.add("Host is a raw IP address rather than a registered domain name.");
        }
        if (f[7] > 0.5) {
            reasons.add("Contains '@' symbol inside the URL, which can obscure the real destination host.");
        }
        if (f[16] > 0.5) {
            reasons.add("Uses a high-risk or frequently abused top-level domain.");
        }
        if (f[17] > 0.5) {
            reasons.add("Hosted on a free/ephemeral subdomain hosting provider.");
        }
        if (f[18] > 0.5) {
            reasons.add("Uses a URL shortener that masks the final landing page.");
        }
        if (f[19] >= 1.0) {
            reasons.add("Contains " + (int) f[19] + " phishing-related credential/action keyword(s).");
        }
        if (f[14] >= 2.0) {
            reasons.add("Deep subdomain nesting detected (" + (int) f[14] + " extra subdomains).");
        }
        if (f[21] > 0.5) {
            reasons.add("Contains punycode ('xn--'), which can indicate a lookalike IDN homograph.");
        }
        if (f[22] > 0.5) {
            reasons.add("Specifies a non-standard network port.");
        }
        if (reasons.isEmpty()) {
            reasons.add(String.format(
                    Locale.ROOT,
                    "Lexical URL model probability=%.1f%% (HTTPS=%s, length=%d).",
                    prob * 100.0,
                    f[4] > 0.5 ? "yes" : "no",
                    url.length()));
        }
        return reasons;
    }

    private static List<String> buildUrlRecommendations(RiskLevel level, double[] f) {
        List<String> recs = new ArrayList<>();
        if (level == RiskLevel.HIGH || level == RiskLevel.CRITICAL) {
            recs.add("Do not open this link or enter passwords, OTPs, or payment details.");
            recs.add("Navigate manually to the official service domain instead of clicking the link.");
        } else if (level == RiskLevel.MEDIUM) {
            recs.add("Verify the domain spelling carefully before opening.");
            if (f[18] > 0.5) {
                recs.add("Expand the shortened URL in a safe preview tool before visiting.");
            }
        } else {
            recs.add("No strong lexical phishing indicators detected; continue verifying unexpected links.");
        }
        return recs;
    }

    private static List<String> buildSmsReasons(
            String body,
            double[] struct,
            List<Map.Entry<String, Double>> tokenContribs,
            RiskLevel level,
            double prob) {
        List<String> reasons = new ArrayList<>();
        if (struct[5] > 0.5) {
            reasons.add("Message embeds a clickable URL or domain reference.");
        }
        if (struct[6] > 0.5) {
            reasons.add("Message includes a numeric callback number or short code.");
        }
        List<String> urgency = SmsFeatureExtractor.findMatchedUrgencyKeywords(body);
        if (!urgency.isEmpty()) {
            int limit = Math.min(5, urgency.size());
            reasons.add("Contains urgency/lure keywords: " + String.join(", ", urgency.subList(0, limit)) + ".");
        }
        if (level != RiskLevel.SAFE && !tokenContribs.isEmpty()) {
            List<String> topTerms = new ArrayList<>();
            for (int i = 0; i < Math.min(4, tokenContribs.size()); i++) {
                topTerms.add(tokenContribs.get(i).getKey());
            }
            reasons.add("High-risk n-gram tokens detected: " + String.join(", ", topTerms) + ".");
        }
        if (reasons.isEmpty()) {
            reasons.add(String.format(
                    Locale.ROOT,
                    "No phishing/spam indicators detected (SMS risk probability=%.1f%%).",
                    prob * 100.0));
        }
        return reasons;
    }

    private static boolean isCommonStopword(String term) {
        switch (term) {
            case "the":
            case "for":
            case "and":
            case "our":
            case "is":
            case "to":
            case "in":
            case "of":
            case "or":
            case "at":
            case "your":
            case "on":
            case "are":
            case "with":
            case "we":
            case "be":
                return true;
            default:
                return false;
        }
    }

    private static List<String> buildSmsRecommendations(RiskLevel level, double[] struct) {
        List<String> recs = new ArrayList<>();
        if (level == RiskLevel.HIGH || level == RiskLevel.CRITICAL) {
            recs.add("Treat this SMS as likely phishing/spam; do not reply or share OTPs.");
            if (struct[5] > 0.5) {
                recs.add("Do not tap the embedded link; check your account directly inside the official app.");
            }
        } else if (level == RiskLevel.MEDIUM) {
            recs.add("Independently verify the sender using an official contact number.");
        } else {
            recs.add("Low phishing risk detected; stay cautious with unsolicited links or requests.");
        }
        return recs;
    }

    private static List<String> buildAppReasons(
            int totalMatched,
            int riskyCount,
            List<Map.Entry<String, Double>> permContribs,
            double prob) {
        List<String> reasons = new ArrayList<>();
        if (!permContribs.isEmpty()) {
            List<String> topPerms = new ArrayList<>();
            for (int i = 0; i < Math.min(4, permContribs.size()); i++) {
                topPerms.add(shortPermissionName(permContribs.get(i).getKey()));
            }
            reasons.add("High-risk permission signals (" + riskyCount + " flagged): " + String.join(", ", topPerms) + ".");
        }
        reasons.add(String.format(
                Locale.ROOT,
                "Evaluated %d modeled permissions (permission-risk probability=%.1f%%).",
                totalMatched,
                prob * 100.0));
        return reasons;
    }

    private static List<String> buildAppRecommendations(RiskLevel level, Set<String> riskyPerms) {
        List<String> recs = new ArrayList<>();
        if (level == RiskLevel.HIGH || level == RiskLevel.CRITICAL) {
            recs.add("Review whether this app genuinely needs SMS, call, or overlay privileges.");
            recs.add("Revoke sensitive runtime permissions in Android Settings or uninstall if untrusted.");
        } else if (level == RiskLevel.MEDIUM) {
            recs.add("Audit granted permissions and restrict background/sensitive access if unused.");
        } else {
            recs.add("Permission footprint appears low-risk; keep Play Protect and OS updates enabled.");
        }
        if (riskyPerms.contains("android.permission.SYSTEM_ALERT_WINDOW")) {
            recs.add("Disable 'Display over other apps' unless required by an accessibility/screen tool.");
        }
        return recs;
    }

    private static String shortPermissionName(String fullPerm) {
        int lastDot = fullPerm.lastIndexOf('.');
        return lastDot >= 0 ? fullPerm.substring(lastDot + 1) : fullPerm;
    }

    private static String summarizeUrl(String url) {
        if (url.length() <= 80) {
            return url;
        }
        return url.substring(0, 77) + "...";
    }

    private static int toScore(double prob) {
        int score = (int) Math.round(prob * 100.0);
        return Math.max(0, Math.min(100, score));
    }

    private static InputStream openResource(String resourcePath) throws IOException {
        InputStream stream = AegisInferenceEngine.class.getResourceAsStream(resourcePath);
        if (stream == null) {
            throw new IOException("Missing model resource on classpath: " + resourcePath);
        }
        return stream;
    }

    private static String readUtf8(InputStream stream) throws IOException {
        byte[] bytes = stream.readAllBytes();
        return new String(bytes, StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    private static MlpModel parseMlpModel(String json) {
        Map<String, Object> root = MiniJson.parseObject(json);
        List<String> featureNames = toStringList((List<Object>) root.get("feature_names"));
        double[] mean = toDoubleArray((List<Object>) root.get("scaler_mean"));
        double[] scale = toDoubleArray((List<Object>) root.get("scaler_scale"));
        double[] explainer = toDoubleArray((List<Object>) root.get("linear_explainer_weights"));

        List<Object> rawLayers = (List<Object>) root.get("layers");
        List<DenseLayer> layers = new ArrayList<>(rawLayers.size());
        for (Object item : rawLayers) {
            Map<String, Object> layerMap = (Map<String, Object>) item;
            double[][] w = toDoubleMatrix((List<Object>) layerMap.get("weights"));
            double[] b = toDoubleArray((List<Object>) layerMap.get("biases"));
            boolean relu = "relu".equals(layerMap.get("activation"));
            layers.add(new DenseLayer(w, b, relu));
        }
        return new MlpModel(featureNames, mean, scale, layers, explainer);
    }

    @SuppressWarnings("unchecked")
    private static SmsModel parseSmsModel(String json) {
        Map<String, Object> root = MiniJson.parseObject(json);
        double intercept = ((Number) root.get("intercept")).doubleValue();
        double[] mean = toDoubleArray((List<Object>) root.get("scaler_mean"));
        double[] scale = toDoubleArray((List<Object>) root.get("scaler_scale"));
        double[] structW = toDoubleArray((List<Object>) root.get("structural_weights"));

        Map<String, Object> rawVocab = (Map<String, Object>) root.get("vocab");
        Map<String, VocabTerm> vocab = new HashMap<>(rawVocab.size());
        for (Map.Entry<String, Object> e : rawVocab.entrySet()) {
            Map<String, Object> termObj = (Map<String, Object>) e.getValue();
            double idf = ((Number) termObj.get("idf")).doubleValue();
            double weight = ((Number) termObj.get("weight")).doubleValue();
            vocab.put(e.getKey(), new VocabTerm(idf, weight));
        }
        return new SmsModel(intercept, mean, scale, structW, Collections.unmodifiableMap(vocab));
    }

    private static List<String> toStringList(List<Object> raw) {
        List<String> out = new ArrayList<>(raw.size());
        for (Object o : raw) {
            out.add(String.valueOf(o));
        }
        return out;
    }

    private static double[] toDoubleArray(List<Object> raw) {
        double[] out = new double[raw.size()];
        for (int i = 0; i < raw.size(); i++) {
            out[i] = ((Number) raw.get(i)).doubleValue();
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static double[][] toDoubleMatrix(List<Object> raw) {
        double[][] out = new double[raw.size()][];
        for (int i = 0; i < raw.size(); i++) {
            out[i] = toDoubleArray((List<Object>) raw.get(i));
        }
        return out;
    }
}
