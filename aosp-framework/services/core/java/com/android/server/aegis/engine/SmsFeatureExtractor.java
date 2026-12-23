package com.android.server.aegis.engine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java SMS tokenizer and structural extractor matching ml/sms_phishing/features.py 1:1.
 */
public final class SmsFeatureExtractor {
    private static final Pattern TOKEN_RE = Pattern.compile("[a-z0-9]{2,}");
    private static final Pattern URL_RE = Pattern.compile(
            "(https?://|www\\.|[a-z0-9-]+\\.(com|net|org|ru|xyz|tk|ly|co|info|top|in|uk)\\b)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern PHONE_OR_CODE_RE = Pattern.compile("\\b\\d{4,12}\\b");

    private static final Set<String> URGENCY_KEYWORDS = new HashSet<>(Arrays.asList(
            "urgent", "immediately", "suspended", "verify", "claim", "prize", "winner",
            "won", "free", "click", "otp", "bank", "account", "expire", "expired",
            "blocked", "kyc", "reward", "cash", "txt", "reply", "call"
    ));

    public static final List<String> STRUCTURAL_FEATURE_NAMES = Arrays.asList(
            "char_length",
            "digit_count",
            "uppercase_ratio",
            "exclamation_count",
            "currency_count",
            "has_url",
            "has_phone_or_shortcode",
            "urgency_keyword_count"
    );

    private SmsFeatureExtractor() {}

    public static List<String> tokenize(String text) {
        String lower = text == null ? "" : text.toLowerCase(Locale.ROOT);
        List<String> unigrams = new ArrayList<>();
        Matcher m = TOKEN_RE.matcher(lower);
        while (m.find()) {
            unigrams.add(m.group());
        }
        List<String> all = new ArrayList<>(unigrams.size() * 2);
        all.addAll(unigrams);
        for (int i = 0; i < unigrams.size() - 1; i++) {
            all.add(unigrams.get(i) + " " + unigrams.get(i + 1));
        }
        return all;
    }

    public static double[] extractStructuralFeatures(String rawText) {
        String text = rawText == null ? "" : rawText;
        String lower = text.toLowerCase(Locale.ROOT);
        int digits = 0;
        int upper = 0;
        int alpha = 0;
        int exclamations = 0;
        int currency = 0;

        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch >= '0' && ch <= '9') {
                digits++;
            }
            if (Character.isLetter(ch)) {
                alpha++;
                if (Character.isUpperCase(ch)) {
                    upper++;
                }
            }
            if (ch == '!') {
                exclamations++;
            }
            if (ch == '$' || ch == '\u00A3' || ch == '\u20AC' || ch == '\u20B9') {
                currency++;
            }
        }

        double hasUrl = URL_RE.matcher(text).find() ? 1.0 : 0.0;
        double hasPhone = PHONE_OR_CODE_RE.matcher(text).find() ? 1.0 : 0.0;

        Set<String> uniqueTokens = new HashSet<>();
        Matcher m = TOKEN_RE.matcher(lower);
        while (m.find()) {
            uniqueTokens.add(m.group());
        }
        int urgencyHits = 0;
        for (String kw : URGENCY_KEYWORDS) {
            if (uniqueTokens.contains(kw)) {
                urgencyHits++;
            }
        }

        return new double[] {
                text.length(),
                digits,
                (double) upper / Math.max(1, alpha),
                exclamations,
                currency,
                hasUrl,
                hasPhone,
                urgencyHits
        };
    }

    public static List<String> findMatchedUrgencyKeywords(String rawText) {
        String lower = rawText == null ? "" : rawText.toLowerCase(Locale.ROOT);
        Set<String> seen = new HashSet<>();
        List<String> hits = new ArrayList<>();
        Matcher m = TOKEN_RE.matcher(lower);
        while (m.find()) {
            String tok = m.group();
            if (URGENCY_KEYWORDS.contains(tok) && seen.add(tok)) {
                hits.add(tok);
            }
        }
        return hits;
    }
}
