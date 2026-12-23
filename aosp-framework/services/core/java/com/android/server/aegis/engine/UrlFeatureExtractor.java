package com.android.server.aegis.engine;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java lexical URL feature extractor matching ml/url_phishing/features.py 1:1.
 * Performs purely local string analysis with zero network or DNS calls.
 */
public final class UrlFeatureExtractor {
    public static final List<String> FEATURE_NAMES = Arrays.asList(
            "url_length",
            "host_length",
            "path_length",
            "query_length",
            "is_https",
            "is_http",
            "has_ip_host",
            "has_at_symbol",
            "has_double_slash_in_path",
            "dot_count",
            "hyphen_count_host",
            "digit_count_url",
            "digit_ratio_url",
            "special_char_count",
            "subdomain_count",
            "tld_length",
            "is_suspicious_tld",
            "is_free_host_suffix",
            "is_url_shortener",
            "suspicious_token_count",
            "host_entropy",
            "has_punycode",
            "has_non_standard_port"
    );

    private static final Set<String> SUSPICIOUS_TLDS = new HashSet<>(Arrays.asList(
            "ru", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work",
            "click", "link", "info", "biz", "pw", "cc", "su", "ws", "icu", "buzz"
    ));

    private static final List<String> FREE_HOST_SUFFIXES = Arrays.asList(
            "firebaseapp.com", "web.app", "herokuapp.com", "blogspot.com",
            "wordpress.com", "github.io", "netlify.app", "vercel.app",
            "pages.dev", "000webhostapp.com", "duckdns.org", "ngrok.io"
    );

    private static final List<String> SUSPICIOUS_TOKENS = Arrays.asList(
            "login", "signin", "verify", "secure", "account", "update", "confirm",
            "bank", "paypal", "wallet", "auth", "password", "billing", "invoice",
            "unlock", "support", "service", "webscr", "recover"
    );

    private static final Set<String> SHORTENER_HOSTS = new HashSet<>(Arrays.asList(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
            "tiny.cc", "rb.gy", "cutt.ly", "shorturl.at"
    ));

    private static final String SPECIAL_CHARS = "-_?=&%$!~*+,;@";

    public static final class ParsedUrl {
        public final String scheme;
        public final String host;
        public final String path;
        public final String query;
        public final Integer port;

        ParsedUrl(String scheme, String host, String path, String query, Integer port) {
            this.scheme = scheme;
            this.host = host;
            this.path = path;
            this.query = query;
            this.port = port;
        }
    }

    private UrlFeatureExtractor() {}

    public static ParsedUrl parsePermissive(String rawUrl) {
        String url = rawUrl == null ? "" : rawUrl.trim();
        String lower = url.toLowerCase(Locale.ROOT);
        int schemeIdx = lower.indexOf("://");
        String scheme = "";
        String rest = lower;
        if (schemeIdx >= 0) {
            scheme = lower.substring(0, schemeIdx);
            rest = lower.substring(schemeIdx + 3);
        }

        // Strip fragment
        int hashIdx = rest.indexOf('#');
        if (hashIdx >= 0) {
            rest = rest.substring(0, hashIdx);
        }

        // Split query
        String query = "";
        int queryIdx = rest.indexOf('?');
        if (queryIdx >= 0) {
            query = rest.substring(queryIdx + 1);
            rest = rest.substring(0, queryIdx);
        }

        // Split authority and path
        String netloc;
        String path = "";
        int slashIdx = rest.indexOf('/');
        if (slashIdx >= 0) {
            netloc = rest.substring(0, slashIdx);
            path = rest.substring(slashIdx);
        } else {
            netloc = rest;
        }

        int atIdx = netloc.lastIndexOf('@');
        String hostPort = atIdx >= 0 ? netloc.substring(atIdx + 1) : netloc;
        Integer port = null;
        String host = hostPort;
        if (!hostPort.startsWith("[")) {
            int colonIdx = hostPort.lastIndexOf(':');
            if (colonIdx >= 0) {
                String maybePort = hostPort.substring(colonIdx + 1);
                if (isAllDigits(maybePort) && !maybePort.isEmpty()) {
                    try {
                        port = Integer.parseInt(maybePort);
                        host = hostPort.substring(0, colonIdx);
                    } catch (NumberFormatException ignored) {
                        // Treat malformed port as part of host
                    }
                }
            }
        }
        host = stripBracketsAndTrailingDots(host);
        return new ParsedUrl(scheme, host, path, query, port);
    }

    public static double[] extract(String rawUrl) {
        String url = rawUrl == null ? "" : rawUrl.trim();
        String lower = url.toLowerCase(Locale.ROOT);
        ParsedUrl parsed = parsePermissive(url);

        String host = parsed.host;
        String[] labels = Arrays.stream(host.split("\\."))
                .filter(s -> !s.isEmpty())
                .toArray(String[]::new);
        String tld = labels.length >= 2 ? labels[labels.length - 1] : "";
        int subdomainCount = Math.max(0, labels.length - 2);

        int dotCount = 0;
        int digitCount = 0;
        int specialChars = 0;
        for (int i = 0; i < url.length(); i++) {
            char ch = url.charAt(i);
            if (ch == '.') {
                dotCount++;
            }
            if (ch >= '0' && ch <= '9') {
                digitCount++;
            }
            if (SPECIAL_CHARS.indexOf(ch) >= 0) {
                specialChars++;
            }
        }

        int hyphenCountHost = 0;
        for (int i = 0; i < host.length(); i++) {
            if (host.charAt(i) == '-') {
                hyphenCountHost++;
            }
        }

        int suspTokens = 0;
        for (String tok : SUSPICIOUS_TOKENS) {
            if (lower.contains(tok)) {
                suspTokens++;
            }
        }

        double isFreeHost = 0.0;
        for (String suf : FREE_HOST_SUFFIXES) {
            if (host.equals(suf) || host.endsWith("." + suf)) {
                isFreeHost = 1.0;
                break;
            }
        }

        double isShortener = SHORTENER_HOSTS.contains(host) ? 1.0 : 0.0;
        double hasNonStdPort = (parsed.port != null && parsed.port != 80 && parsed.port != 443) ? 1.0 : 0.0;

        return new double[] {
                url.length(),
                host.length(),
                parsed.path.length(),
                parsed.query.length(),
                "https".equals(parsed.scheme) ? 1.0 : 0.0,
                "http".equals(parsed.scheme) ? 1.0 : 0.0,
                isIpAddress(host) ? 1.0 : 0.0,
                url.indexOf('@') >= 0 ? 1.0 : 0.0,
                parsed.path.contains("//") ? 1.0 : 0.0,
                dotCount,
                hyphenCountHost,
                digitCount,
                (double) digitCount / Math.max(1, url.length()),
                specialChars,
                subdomainCount,
                tld.length(),
                SUSPICIOUS_TLDS.contains(tld) ? 1.0 : 0.0,
                isFreeHost,
                isShortener,
                suspTokens,
                shannonEntropy(host),
                host.contains("xn--") ? 1.0 : 0.0,
                hasNonStdPort
        };
    }

    public static double shannonEntropy(String text) {
        if (text == null || text.isEmpty()) {
            return 0.0;
        }
        Map<Character, Integer> counts = new HashMap<>();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            counts.put(c, counts.getOrDefault(c, 0) + 1);
        }
        double len = text.length();
        double ent = 0.0;
        for (int count : counts.values()) {
            double p = count / len;
            ent -= p * (Math.log(p) / Math.log(2.0));
        }
        return ent;
    }

    public static boolean isIpAddress(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String clean = stripBracketsAndTrailingDots(host);
        String[] parts = clean.split("\\.", -1);
        if (parts.length == 4) {
            for (String p : parts) {
                if (p.isEmpty() || p.length() > 3 || !isAllDigits(p)) {
                    return false;
                }
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) {
                    return false;
                }
            }
            return true;
        }
        // Basic syntactic IPv6 check (contains >=2 colons and only hex/colons/dots)
        int colons = 0;
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            if (c == ':') {
                colons++;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.')) {
                return false;
            }
        }
        return colons >= 2;
    }

    private static String stripBracketsAndTrailingDots(String s) {
        String out = s;
        if (out.startsWith("[") && out.endsWith("]") && out.length() >= 2) {
            out = out.substring(1, out.length() - 1);
        }
        while (out.endsWith(".")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
