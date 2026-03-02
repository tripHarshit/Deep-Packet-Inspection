package com.harshit.deeppacketinspection.engine;

import com.harshit.deeppacketinspection.types.FiveTuple;
import com.harshit.deeppacketinspection.types.PacketJob;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Load Balancer thread – mirrors the C++ LoadBalancer.
 * <p>
 * Receives packets from a shared input queue, hashes the {@link FiveTuple}
 * using consistent hashing, and dispatches each packet to the correct
 * {@link FastPathProcessor}'s queue.
 */
public class LoadBalancer implements Runnable {

    private static final Logger log = LoggerFactory.getLogger(LoadBalancer.class);

    private final int lbId;
    private final int fpStartId;
    private final LinkedBlockingQueue<PacketJob> inputQueue;
    private final List<LinkedBlockingQueue<PacketJob>> fpQueues;

    private volatile boolean running;

    // Stats
    private long packetsReceived;
    private long packetsDispatched;
    private final long[] perFpCounts;

    public LoadBalancer(int lbId,
                        List<LinkedBlockingQueue<PacketJob>> fpQueues,
                        int fpStartId,
                        int queueCapacity) {
        this.lbId       = lbId;
        this.fpStartId  = fpStartId;
        this.fpQueues   = fpQueues;
        this.inputQueue = new LinkedBlockingQueue<>(queueCapacity);
        this.perFpCounts = new long[fpQueues.size()];
    }

    /** The queue that the reader thread pushes packets into. */
    public LinkedBlockingQueue<PacketJob> getInputQueue() { return inputQueue; }

    public int getId() { return lbId; }

    public void stop() { running = false; }

    @Override
    public void run() {
        running = true;
        log.info("[LB{}] Started (serving FP{}-FP{})", lbId, fpStartId, fpStartId + fpQueues.size() - 1);

        while (running) {
            try {
                PacketJob job = inputQueue.poll(100, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (job == null) continue;

                packetsReceived++;

                int fpIndex = selectFp(job.getTuple());
                fpQueues.get(fpIndex).put(job);

                packetsDispatched++;
                perFpCounts[fpIndex]++;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        log.info("[LB{}] Stopped", lbId);
    }

    /**
     * Consistent hash to select a Fast Path thread index (within this LB's pool).
     */
    private int selectFp(FiveTuple tuple) {
        int hash = tuple.hashCode();
        return Math.floorMod(hash, fpQueues.size());
    }

    // ── Stats ────────────────────────────────────────────────────────────────

    public record LBStats(long packetsReceived, long packetsDispatched, long[] perFpPackets) {}

    public LBStats getStats() {
        return new LBStats(packetsReceived, packetsDispatched, perFpCounts.clone());
    }
}
