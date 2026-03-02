package com.harshit.deeppacketinspection.engine;

import com.harshit.deeppacketinspection.types.*;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;

/**
 * Per-FastPath connection tracker – maintains a flow table keyed by {@link FiveTuple}.
 * <p>
 * Each FP thread owns exactly one instance, so <strong>no synchronization</strong> is needed.
 * Mirrors the C++ ConnectionTracker.
 */
public class ConnectionTracker {

    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    private long totalSeen;
    private long classifiedCount;
    private long blockedCount;

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    // ────────────────────────────────────────────────────────────────────────

    /** Get existing connection or create a new one for the given tuple. */
    public Connection getOrCreate(FiveTuple tuple) {
        Connection c = connections.get(tuple);
        if (c != null) return c;

        if (connections.size() >= maxConnections) evictOldest();

        c = new Connection(tuple);
        connections.put(tuple, c);
        totalSeen++;
        return c;
    }

    /** Lookup an existing connection (checks forward & reverse tuple). */
    public Connection get(FiveTuple tuple) {
        Connection c = connections.get(tuple);
        if (c != null) return c;
        return connections.get(tuple.reverse());
    }

    /** Classify a connection once. */
    public void classify(Connection conn, AppType app, String sni) {
        if (conn == null || conn.getState() == ConnectionState.CLASSIFIED) return;
        conn.setAppType(app);
        conn.setSni(sni);
        conn.setState(ConnectionState.CLASSIFIED);
        classifiedCount++;
    }

    /** Mark connection as blocked. */
    public void block(Connection conn) {
        if (conn == null) return;
        conn.setState(ConnectionState.BLOCKED);
        conn.setAction(PacketAction.DROP);
        blockedCount++;
    }

    /** Mark connection as closed. */
    public void close(FiveTuple tuple) {
        Connection c = connections.get(tuple);
        if (c != null) c.setState(ConnectionState.CLOSED);
    }

    /** Remove stale / closed connections older than timeout. */
    public int cleanupStale(Duration timeout) {
        Instant cutoff = Instant.now().minus(timeout);
        int removed = 0;
        var it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection c = it.next().getValue();
            if (c.getLastSeen().isBefore(cutoff) || c.getState() == ConnectionState.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    /** Iterate over all connections. */
    public void forEach(Consumer<Connection> action) {
        connections.values().forEach(action);
    }

    public int getActiveCount()         { return connections.size(); }
    public long getTotalSeen()          { return totalSeen; }
    public long getClassifiedCount()    { return classifiedCount; }
    public long getBlockedCount()       { return blockedCount; }
    public int getFpId()                { return fpId; }

    public void clear() { connections.clear(); }

    // ────────────────────────────────────────────────────────────────────────

    private void evictOldest() {
        if (connections.isEmpty()) return;
        FiveTuple oldestKey = null;
        Instant oldestTime = Instant.MAX;
        for (var entry : connections.entrySet()) {
            if (entry.getValue().getLastSeen().isBefore(oldestTime)) {
                oldestTime = entry.getValue().getLastSeen();
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) connections.remove(oldestKey);
    }

    // ────────────────────────────────────────────────────────────────────────
    // Stats DTO
    // ────────────────────────────────────────────────────────────────────────

    public record TrackerStats(long activeConnections, long totalSeen,
                               long classifiedConnections, long blockedConnections) {}

    public TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount);
    }
}
