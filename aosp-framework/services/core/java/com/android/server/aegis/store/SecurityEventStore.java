package com.android.server.aegis.store;

import com.android.server.aegis.model.AegisAnalysisData;
import com.android.server.aegis.model.AnalysisType;
import com.android.server.aegis.model.RiskLevel;

import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe bounded history store for AegisSecurityService events.
 * Uses a capped ring buffer to protect system_server memory.
 */
public final class SecurityEventStore {
    public static final int DEFAULT_MAX_EVENTS = 200;

    private final int maxEvents;
    private final Deque<AegisAnalysisData> events = new ArrayDeque<>();
    private final AtomicLong totalAnalyses = new AtomicLong(0);
    private final AtomicLong highRiskCount = new AtomicLong(0);
    private long nextEventId = 1;

    public static final class StoredEvent {
        public final long eventId;
        public final AegisAnalysisData data;

        StoredEvent(long eventId, AegisAnalysisData data) {
            this.eventId = eventId;
            this.data = data;
        }
    }

    private final Deque<StoredEvent> indexedEvents = new ArrayDeque<>();

    public SecurityEventStore() {
        this(DEFAULT_MAX_EVENTS);
    }

    public SecurityEventStore(int maxEvents) {
        if (maxEvents <= 0) {
            throw new IllegalArgumentException("maxEvents must be positive");
        }
        this.maxEvents = maxEvents;
    }

    public synchronized StoredEvent record(AegisAnalysisData data) {
        long id = nextEventId++;
        StoredEvent stored = new StoredEvent(id, data);
        if (indexedEvents.size() >= maxEvents) {
            indexedEvents.removeFirst();
            events.removeFirst();
        }
        indexedEvents.addLast(stored);
        events.addLast(data);
        totalAnalyses.incrementAndGet();
        if (data.getRiskLevel() == RiskLevel.HIGH || data.getRiskLevel() == RiskLevel.CRITICAL) {
            highRiskCount.incrementAndGet();
        }
        return stored;
    }

    public synchronized List<StoredEvent> getRecent(int maxCount) {
        int limit = Math.max(0, Math.min(maxCount, indexedEvents.size()));
        List<StoredEvent> out = new ArrayList<>(limit);
        var it = indexedEvents.descendingIterator();
        while (it.hasNext() && out.size() < limit) {
            out.add(it.next());
        }
        return out;
    }

    public synchronized void clear() {
        indexedEvents.clear();
        events.clear();
    }

    public long getTotalAnalyses() {
        return totalAnalyses.get();
    }

    public long getHighRiskCount() {
        return highRiskCount.get();
    }

    public synchronized int getCurrentStoredCount() {
        return indexedEvents.size();
    }

    public synchronized void dump(PrintWriter pw) {
        pw.println("AegisSecurityService Event Store:");
        pw.println("  Total analyses run: " + totalAnalyses.get());
        pw.println("  High/Critical findings: " + highRiskCount.get());
        pw.println("  Buffered events (" + indexedEvents.size() + "/" + maxEvents + "):");
        for (StoredEvent ev : indexedEvents) {
            AegisAnalysisData d = ev.data;
            pw.printf(
                    Locale.ROOT,
                    "    #%d [%s] level=%s score=%d uid=%d target=%s%n",
                    ev.eventId,
                    d.getAnalysisType(),
                    d.getRiskLevel(),
                    d.getRiskScore(),
                    d.getCallerUid(),
                    d.getTargetSummary());
        }
    }

    public synchronized void dumpJson(PrintWriter pw, String modelVersion, String bootPhase) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"status\": \"ACTIVE\",\n");
        sb.append("  \"model_version\": \"").append(escapeJson(modelVersion)).append("\",\n");
        sb.append("  \"boot_phase\": \"").append(escapeJson(bootPhase)).append("\",\n");
        sb.append("  \"total_analyses\": ").append(totalAnalyses.get()).append(",\n");
        sb.append("  \"high_risk_count\": ").append(highRiskCount.get()).append(",\n");
        sb.append("  \"buffered_events\": ").append(indexedEvents.size()).append(",\n");
        sb.append("  \"max_events\": ").append(maxEvents).append(",\n");
        sb.append("  \"recent_events\": [");
        int count = 0;
        var it = indexedEvents.descendingIterator();
        while (it.hasNext() && count < 10) {
            StoredEvent ev = it.next();
            AegisAnalysisData d = ev.data;
            if (count > 0) {
                sb.append(",");
            }
            sb.append("\n    {\"id\": ").append(ev.eventId)
                    .append(", \"type\": \"").append(d.getAnalysisType().name()).append("\"")
                    .append(", \"level\": \"").append(d.getRiskLevel().name()).append("\"")
                    .append(", \"score\": ").append(d.getRiskScore())
                    .append(", \"uid\": ").append(d.getCallerUid())
                    .append(", \"target\": \"").append(escapeJson(d.getTargetSummary())).append("\"}");
            count++;
        }
        if (count > 0) {
            sb.append("\n  ");
        }
        sb.append("]\n}");
        pw.println(sb.toString());
    }

    private static String escapeJson(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    out.append("\\\"");
                    break;
                case '\\':
                    out.append("\\\\");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }
}
