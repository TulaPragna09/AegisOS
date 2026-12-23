package android.security.aegis;

import android.os.Parcel;
import android.os.Parcelable;

/**
 * Parcelable security audit event returned by AegisSecurityService.getRecentEvents().
 * @hide
 */
public final class AegisSecurityEvent implements Parcelable {
    private final long eventId;
    private final String analysisType;
    private final String targetSummary;
    private final int riskScore;
    private final String riskLevel;
    private final String primaryReason;
    private final long timestampMs;
    private final int callerUid;

    public AegisSecurityEvent(
            long eventId,
            String analysisType,
            String targetSummary,
            int riskScore,
            String riskLevel,
            String primaryReason,
            long timestampMs,
            int callerUid) {
        this.eventId = eventId;
        this.analysisType = analysisType;
        this.targetSummary = targetSummary;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
        this.primaryReason = primaryReason;
        this.timestampMs = timestampMs;
        this.callerUid = callerUid;
    }

    private AegisSecurityEvent(Parcel in) {
        this.eventId = in.readLong();
        this.analysisType = in.readString();
        this.targetSummary = in.readString();
        this.riskScore = in.readInt();
        this.riskLevel = in.readString();
        this.primaryReason = in.readString();
        this.timestampMs = in.readLong();
        this.callerUid = in.readInt();
    }

    public long getEventId() {
        return eventId;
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

    public String getRiskLevel() {
        return riskLevel;
    }

    public String getPrimaryReason() {
        return primaryReason;
    }

    public long getTimestampMs() {
        return timestampMs;
    }

    public int getCallerUid() {
        return callerUid;
    }

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel dest, int flags) {
        dest.writeLong(eventId);
        dest.writeString(analysisType);
        dest.writeString(targetSummary);
        dest.writeInt(riskScore);
        dest.writeString(riskLevel);
        dest.writeString(primaryReason);
        dest.writeLong(timestampMs);
        dest.writeInt(callerUid);
    }

    public static final Creator<AegisSecurityEvent> CREATOR = new Creator<AegisSecurityEvent>() {
        @Override
        public AegisSecurityEvent createFromParcel(Parcel in) {
            return new AegisSecurityEvent(in);
        }

        @Override
        public AegisSecurityEvent[] newArray(int size) {
            return new AegisSecurityEvent[size];
        }
    };
}
