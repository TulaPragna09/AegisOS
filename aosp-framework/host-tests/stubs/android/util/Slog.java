package android.util;

/**
 * Compile-time stub ONLY for android.util.Slog during Plan B host compilation checks.
 * Do NOT copy into AOSP (AOSP provides the real android.util.Slog).
 */
public final class Slog {
    private Slog() {}

    public static int i(String tag, String msg) {
        return 0;
    }

    public static int e(String tag, String msg, Throwable tr) {
        return 0;
    }

    public static int wtf(String tag, String msg, Throwable tr) {
        return 0;
    }
}
