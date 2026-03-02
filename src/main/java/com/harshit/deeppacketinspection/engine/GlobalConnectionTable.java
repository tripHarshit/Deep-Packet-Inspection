package com.harshit.deeppacketinspection.engine;

import com.harshit.deeppacketinspection.types.AppType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;

/**
 * Aggregates statistics from all FastPath connection trackers.
 * Mirrors the C++ GlobalConnectionTable.
 */
public class GlobalConnectionTable {

    private static final Logger log = LoggerFactory.getLogger(GlobalConnectionTable.class);
    private final List<ConnectionTracker> trackers;

    public GlobalConnectionTable(int numFps) {
        trackers = new ArrayList<>(Collections.nCopies(numFps, null));
    }

    public void registerTracker(int fpId, ConnectionTracker tracker) {
        if (fpId < trackers.size()) {
            trackers.set(fpId, tracker);
        }
    }

    // ── Stats ────────────────────────────────────────────────────────────────

    public record GlobalStats(long totalActiveConnections, long totalConnectionsSeen,
                              Map<AppType, Long> appDistribution,
                              List<Map.Entry<String, Long>> topDomains) {}

    public GlobalStats getGlobalStats() {
        long active = 0;
        long total  = 0;
        Map<AppType, Long> appDist = new EnumMap<>(AppType.class);
        Map<String, Long> domainCounts = new HashMap<>();

        for (ConnectionTracker t : trackers) {
            if (t == null) continue;
            var s = t.getStats();
            active += s.activeConnections();
            total  += s.totalSeen();

            t.forEach(conn -> {
                appDist.merge(conn.getAppType(), 1L, Long::sum);
                if (conn.getSni() != null && !conn.getSni().isEmpty()) {
                    domainCounts.merge(conn.getSni(), 1L, Long::sum);
                }
            });
        }

        List<Map.Entry<String, Long>> topDomains = domainCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(20)
                .toList();

        return new GlobalStats(active, total, appDist, topDomains);
    }

    public String generateReport() {
        var stats = getGlobalStats();
        StringBuilder sb = new StringBuilder();

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Active Connections:     %10d                          ║%n", stats.totalActiveConnections()));
        sb.append(String.format("║ Total Connections Seen: %10d                          ║%n", stats.totalConnectionsSeen()));

        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION BREAKDOWN                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = stats.appDistribution().values().stream().mapToLong(Long::longValue).sum();

        stats.appDistribution().entrySet().stream()
                .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
                .forEach(e -> {
                    double pct = total > 0 ? (100.0 * e.getValue() / total) : 0;
                    sb.append(String.format("║ %-20s %10d (%5.1f%%)           ║%n",
                            e.getKey(), e.getValue(), pct));
                });

        if (!stats.topDomains().isEmpty()) {
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║                      TOP DOMAINS                             ║\n");
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");

            for (var entry : stats.topDomains()) {
                String domain = entry.getKey().length() > 35
                        ? entry.getKey().substring(0, 32) + "..."
                        : entry.getKey();
                sb.append(String.format("║ %-40s %10d           ║%n", domain, entry.getValue()));
            }
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
