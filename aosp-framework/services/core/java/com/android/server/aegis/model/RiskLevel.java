package com.android.server.aegis.model;

/** Severity classifications returned by AegisSecurityService analyses. */
public enum RiskLevel {
    SAFE,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL;

    public static RiskLevel fromScore(int score) {
        if (score >= 85) {
            return CRITICAL;
        } else if (score >= 65) {
            return HIGH;
        } else if (score >= 40) {
            return MEDIUM;
        } else if (score >= 15) {
            return LOW;
        }
        return SAFE;
    }
}
