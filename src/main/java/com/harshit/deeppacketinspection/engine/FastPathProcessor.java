package com.harshit.deeppacketinspection.engine;

import com.harshit.deeppacketinspection.parser.SniExtractor;
import com.harshit.deeppacketinspection.types.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

/**
 * Fast Path processor thread – mirrors the C++ FastPathProcessor.
 * <p>
 * Performs:
 * <ol>
 *   <li>Connection tracking (per-FP, no lock needed)</li>
 *   <li>Deep Packet Inspection (SNI, HTTP Host, DNS)</li>
 *   <li>Rule matching</li>
 *   <li>Forward/Drop decision</li>
 * </ol>
 */
public class FastPathProcessor implements Runnable {

    private static final Logger log = LoggerFactory.getLogger(FastPathProcessor.class);

    private final int fpId;
    private final LinkedBlockingQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final BiConsumer<PacketJob, PacketAction> outputCallback;

    private volatile boolean running;

    // Stats (accessed from outside after stop – no need for atomics during single-thread run)
    private final AtomicLong packetsProcessed  = new AtomicLong();
    private final AtomicLong packetsForwarded  = new AtomicLong();
    private final AtomicLong packetsDropped    = new AtomicLong();
    private final AtomicLong sniExtractions    = new AtomicLong();
    private final AtomicLong classificationHits= new AtomicLong();

    public FastPathProcessor(int fpId,
                             RuleManager ruleManager,
                             BiConsumer<PacketJob, PacketAction> outputCallback,
                             int queueCapacity) {
        this.fpId           = fpId;
        this.ruleManager    = ruleManager;
        this.outputCallback = outputCallback;
        this.inputQueue     = new LinkedBlockingQueue<>(queueCapacity);
        this.connTracker    = new ConnectionTracker(fpId);
    }

    public LinkedBlockingQueue<PacketJob> getInputQueue() { return inputQueue; }
    public ConnectionTracker getConnectionTracker()       { return connTracker; }
    public int getId() { return fpId; }

    public void stop() { running = false; }

    @Override
    public void run() {
        running = true;
        log.info("[FP{}] Started", fpId);

        while (running) {
            try {
                PacketJob job = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                if (job == null) {
                    connTracker.cleanupStale(Duration.ofSeconds(300));
                    continue;
                }

                packetsProcessed.incrementAndGet();

                PacketAction action = processPacket(job);

                if (outputCallback != null) {
                    outputCallback.accept(job, action);
                }

                if (action == PacketAction.DROP) {
                    packetsDropped.incrementAndGet();
                } else {
                    packetsForwarded.incrementAndGet();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        log.info("[FP{}] Stopped (processed {} packets)", fpId, packetsProcessed.get());
    }

    // ────────────────────────────────────────────────────────────────────────
    // Core processing pipeline
    // ────────────────────────────────────────────────────────────────────────

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreate(job.getTuple());

        // Update stats
        conn.update(job.getData().length, true);

        // TCP state tracking
        if (job.getTuple().protocol() == 6) {
            updateTcpState(conn, job.getTcpFlags());
        }

        // Already blocked → drop
        if (conn.getState() == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        // Inspect payload if not yet classified
        if (conn.getState() != ConnectionState.CLASSIFIED && job.getPayloadLength() > 0) {
            inspectPayload(job, conn);
        }

        // Check rules
        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.getPayloadLength() == 0 || job.getPayloadOffset() >= job.getData().length) return;

        byte[] data = job.getData();
        int off = job.getPayloadOffset();
        int len = job.getPayloadLength();

        // 1) TLS SNI
        if (tryExtractSni(data, off, len, job, conn)) return;

        // 2) HTTP Host
        if (tryExtractHttpHost(data, off, len, conn)) return;

        // 3) DNS
        if (job.getTuple().dstPort() == 53 || job.getTuple().srcPort() == 53) {
            var domain = SniExtractor.extractDnsQuery(data, off, len);
            if (domain.isPresent()) {
                connTracker.classify(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // 4) Fallback port-based
        if (job.getTuple().dstPort() == 80) {
            connTracker.classify(conn, AppType.HTTP, "");
        } else if (job.getTuple().dstPort() == 443) {
            connTracker.classify(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSni(byte[] data, int off, int len, PacketJob job, Connection conn) {
        if (job.getTuple().dstPort() != 443 && len < 50) return false;
        if (off >= data.length || len == 0) return false;

        var sni = SniExtractor.extractSni(data, off, len);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.fromSni(sni.get());
            connTracker.classify(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHttpHost(byte[] data, int off, int len, Connection conn) {
        if (conn.getTuple().dstPort() != 80) return false;
        if (off >= data.length || len == 0) return false;

        var host = SniExtractor.extractHttpHost(data, off, len);
        if (host.isPresent()) {
            AppType app = AppType.fromSni(host.get());
            connTracker.classify(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) return PacketAction.FORWARD;

        var reason = ruleManager.shouldBlock(
                job.getTuple().srcIp(),
                job.getTuple().dstPort(),
                conn.getAppType(),
                conn.getSni());

        if (reason != null) {
            log.info("[FP{}] BLOCKED packet: {} {}", fpId, reason.type(), reason.detail());
            connTracker.block(conn);
            return PacketAction.DROP;
        }

        return PacketAction.FORWARD;
    }

    private void updateTcpState(Connection conn, int flags) {
        if ((flags & 0x02) != 0) { // SYN
            if ((flags & 0x10) != 0) { // SYN+ACK
                conn.setSynAckSeen(true);
            } else {
                conn.setSynSeen(true);
            }
        }

        if (conn.isSynSeen() && conn.isSynAckSeen() && (flags & 0x10) != 0) {
            if (conn.getState() == ConnectionState.NEW) {
                conn.setState(ConnectionState.ESTABLISHED);
            }
        }

        if ((flags & 0x01) != 0) conn.setFinSeen(true); // FIN
        if ((flags & 0x04) != 0) conn.setState(ConnectionState.CLOSED); // RST
        if (conn.isFinSeen() && (flags & 0x10) != 0) conn.setState(ConnectionState.CLOSED); // FIN+ACK
    }

    // ── Stats ────────────────────────────────────────────────────────────────

    public record FPStats(long packetsProcessed, long packetsForwarded, long packetsDropped,
                          long connectionsTracked, long sniExtractions, long classificationHits) {}

    public FPStats getStats() {
        return new FPStats(
                packetsProcessed.get(), packetsForwarded.get(), packetsDropped.get(),
                connTracker.getActiveCount(), sniExtractions.get(), classificationHits.get());
    }
}
