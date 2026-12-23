package android.security.aegis;

import android.os.Parcel;
import android.os.Parcelable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Parcelable risk assessment returned across Binder IPC by AegisSecurityService.
 * @hide
 */
public final class AegisRiskReport implements Parcelable {
    private final String analysisType;
    private final String targetSummary;
    private final int riskScore;
    private final double probability;
    private final String riskLevel;
    private final List<String> reasons;
    private final List<String> recommendations;
    private final long timestampMs;
    private final String modelVersion;

    public AegisRiskReport(
            String analysisType,
            String targetSummary,
            int riskScore,
            double probability,
            String riskLevel,
            List<String> reasons,
            List<String> recommendations,
            long timestampMs,
            String modelVersion) {
        this.analysisType = analysisType;
        this.targetSummary = targetSummary;
        this.riskScore = riskScore;
        this.probability = probability;
        this.riskLevel = riskLevel;
        this.reasons = reasons == null ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(reasons));
        this.recommendations = recommendations == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<>(recommendations));
        this.timestampMs = timestampMs;
        this.modelVersion = modelVersion;
    }

    private AegisRiskReport(Parcel in) {
        this.analysisType = in.readString();
        this.targetSummary = in.readString();
        this.riskScore = in.readInt();
        this.probability = in.readDouble();
        this.riskLevel = in.readString();
        List<String> r = new ArrayList<>();
        in.readStringList(r);
        this.reasons = Collections.unmodifiableList(r);
        List<String> rec = new ArrayList<>();
        in.readStringList(rec);
        this.recommendations = Collections.unmodifiableList(rec);
        this.timestampMs = in.readLong();
        this.modelVersion = in.readString();
    }

    public String getAnalysisType() {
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

    public String getRiskLevel() {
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

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel dest, int flags) {
        dest.writeString(analysisType);
        dest.writeString(targetSummary);
        dest.writeInt(riskScore);
        dest.writeDouble(probability);
        dest.writeString(riskLevel);
        dest.writeStringList(reasons);
        dest.writeStringList(recommendations);
        dest.writeLong(timestampMs);
        dest.writeString(modelVersion);
    }

    public static final Creator<AegisRiskReport> CREATOR = new Creator<AegisRiskReport>() {
        @Override
        public AegisRiskReport createFromParcel(Parcel in) {
            return new AegisRiskReport(in);
        }

        @Override
        public AegisRiskReport[] newArray(int size) {
            return new AegisRiskReport[size];
        }
    };
}
