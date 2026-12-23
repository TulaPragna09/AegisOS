package com.android.server.aegis.model;

import java.util.Collections;
import java.util.List;

/** Immutable domain result produced by AegisSecurityCore and serialized into AegisRiskReport. */
public final class AegisAnalysisData {
    private final AnalysisType analysisType;
    private final String targetSummary;
    private final int riskScore;
    private final double probability;
    private final RiskLevel riskLevel;
    private final List<String> reasons;
    private final List<String> recommendations;
    private final long timestampMs;
    private final String modelVersion;
    private final int callerUid;

    public AegisAnalysisData(
            AnalysisType analysisType,
            String targetSummary,
            int riskScore,
            double probability,
            RiskLevel riskLevel,
            List<String> reasons,
            List<String> recommendations,
            long timestampMs,
            String modelVersion,
            int callerUid) {
        this.analysisType = analysisType;
        this.targetSummary = targetSummary;
        this.riskScore = riskScore;
        this.probability = probability;
        this.riskLevel = riskLevel;
        this.reasons = Collections.unmodifiableList(reasons);
        this.recommendations = Collections.unmodifiableList(recommendations);
        this.timestampMs = timestampMs;
        this.modelVersion = modelVersion;
        this.callerUid = callerUid;
    }

    public AnalysisType getAnalysisType() {
        return analysisType;
    }

    public String getTargetSummary() {
        return targetSummary;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public double getProbability() {
        return probability;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public List<String> getReasons() {
        return reasons;
    }

    public List<String> getRecommendations() {
        return recommendations;
    }

    public long getTimestampMs() {
        return timestampMs;
    }

    public String getModelVersion() {
        return modelVersion;
    }

    public int getCallerUid() {
        return callerUid;
    }
}
