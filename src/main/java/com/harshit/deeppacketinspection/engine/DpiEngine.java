package com.harshit.deeppacketinspection.engine;

import com.harshit.deeppacketinspection.io.PcapFileReader;
import com.harshit.deeppacketinspection.io.PcapFileWriter;
import com.harshit.deeppacketinspection.types.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.*;

/**
 * Main DPI Engine orchestrator – mirrors the C++ DPIEngine.
 * <p>
 * Architecture:
 * <pre>
 *   PcapReader  →  LB threads  →  FP threads  →  output writer
 * </pre>
 * Uses {@link LinkedBlockingQueue} everywhere in place of the custom C++ ThreadSafeQueue.
 */
public class DpiEngine {

    private static final Logger log = LoggerFactory.getLogger(DpiEngine.class);

    // ── Configuration ────────────────────────────────────────────────────────
    public record Config(int numLoadBalancers, int fpsPerLb, int queueSize,
                         String rulesFile, boolean verbose) {
        public Config() { this(2, 2, 10_000, "", false); }
    }

    private final Config config;
    private final RuleManager ruleManager = new RuleManager();
    private final DpiStats stats = new DpiStats();

    // Thread infrastructure
    private final List<LoadBalancer> loadBalancers = new ArrayList<>();
    private final List<FastPathProcessor> fastPaths = new ArrayList<>();
    private final ExecutorService lbExecutor;
    private final ExecutorService fpExecutor;

    private GlobalConnectionTable globalConnTable;
    private PcapFileWriter pcapWriter;
    private final LinkedBlockingQueue<PacketJob> outputQueue;

    private volatile boolean running;

    public DpiEngine(Config config) {
        this.config = config;
        this.outputQueue = new LinkedBlockingQueue<>(config.queueSize());

        int totalFps = config.numLoadBalancers() * config.fpsPerLb();
        this.lbExecutor = Executors.newFixedThreadPool(config.numLoadBalancers(),
                r -> { Thread t = new Thread(r); t.setDaemon(true); t.setName("LB-" + t.threadId()); return t; });
        this.fpExecutor = Executors.newFixedThreadPool(totalFps,
                r -> { Thread t = new Thread(r); t.setDaemon(true); t.setName("FP-" + t.threadId()); return t; });

        printBanner();
    }

    // ════════════════════════════════════════════════════════════════════════
    // Initialization
    // ════════════════════════════════════════════════════════════════════════

    public boolean initialize() {
        // Load rules if specified
        if (config.rulesFile() != null && !config.rulesFile().isEmpty()) {
            ruleManager.loadRules(config.rulesFile());
        }

        int totalFps = config.numLoadBalancers() * config.fpsPerLb();

        // Create FP processors
        for (int i = 0; i < totalFps; i++) {
            fastPaths.add(new FastPathProcessor(i, ruleManager, this::handleOutput, config.queueSize()));
        }

        // Create LB threads, each serving a slice of FP queues
        for (int lb = 0; lb < config.numLoadBalancers(); lb++) {
            int fpStart = lb * config.fpsPerLb();
            List<LinkedBlockingQueue<PacketJob>> fpQueues = new ArrayList<>();
            for (int j = 0; j < config.fpsPerLb(); j++) {
                fpQueues.add(fastPaths.get(fpStart + j).getInputQueue());
            }
            loadBalancers.add(new LoadBalancer(lb, fpQueues, fpStart, config.queueSize()));
        }

        // Global connection table
        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fastPaths.get(i).getConnectionTracker());
        }

        log.info("[DPIEngine] Initialized successfully");
        return true;
    }

    // ════════════════════════════════════════════════════════════════════════
    // Lifecycle
    // ════════════════════════════════════════════════════════════════════════

    /** Start all worker threads. */
    public void start() {
        if (running) return;
        running = true;

        // Start FP threads
        for (FastPathProcessor fp : fastPaths) fpExecutor.submit(fp);
        // Start LB threads
        for (LoadBalancer lb : loadBalancers)  lbExecutor.submit(lb);

        log.info("[DPIEngine] All threads started");
    }

    /** Stop all worker threads gracefully. */
    public void stop() {
        if (!running) return;
        running = false;

        loadBalancers.forEach(LoadBalancer::stop);
        fastPaths.forEach(FastPathProcessor::stop);
        lbExecutor.shutdown();
        fpExecutor.shutdown();

        try {
            lbExecutor.awaitTermination(5, TimeUnit.SECONDS);
            fpExecutor.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        log.info("[DPIEngine] All threads stopped");
    }

    // ════════════════════════════════════════════════════════════════════════
    // File processing
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Process a PCAP file end-to-end: read → LB → FP → output PCAP.
     */
    public boolean processFile(String inputFile, String outputFile) {
        log.info("[DPIEngine] Processing: {}", inputFile);
        log.info("[DPIEngine] Output to:  {}", outputFile);

        if (fastPaths.isEmpty()) initialize();

        // Open output writer
        try {
            pcapWriter = new PcapFileWriter(outputFile);
        } catch (IOException e) {
            log.error("[DPIEngine] Cannot open output file", e);
            return false;
        }

        // Start worker threads + output consumer
        start();
        Thread outputThread = Thread.ofVirtual().name("output-writer").start(this::outputThreadFunc);

        // Read input file (blocking – runs on calling thread)
        PcapFileReader reader = new PcapFileReader();
        reader.readAll(inputFile, this::dispatchToLb);

        // Wait for pipeline to drain
        try { Thread.sleep(500); } catch (InterruptedException ignored) {}

        stop();

        // Drain remaining output queue
        try { outputThread.join(2_000); } catch (InterruptedException ignored) {}

        // Close output
        try { pcapWriter.close(); } catch (IOException ignored) {}

        // Print reports
        log.info(generateReport());
        log.info(generateClassificationReport());

        return true;
    }

    private void dispatchToLb(PacketJob job) {
        stats.totalPackets().incrementAndGet();
        stats.totalBytes().addAndGet(job.getData().length);

        if (job.getTuple().protocol() == 6) {
            stats.tcpPackets().incrementAndGet();
        } else if (job.getTuple().protocol() == 17) {
            stats.udpPackets().incrementAndGet();
        } else {
            stats.otherPackets().incrementAndGet();
        }

        // Select LB via hash
        int lbIndex = Math.floorMod(job.getTuple().hashCode(), loadBalancers.size());
        try {
            loadBalancers.get(lbIndex).getInputQueue().put(job);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets().incrementAndGet();
            return;
        }
        stats.forwardedPackets().incrementAndGet();
        outputQueue.offer(job);
    }

    private void outputThreadFunc() {
        while (running || !outputQueue.isEmpty()) {
            try {
                PacketJob job = outputQueue.poll(100, TimeUnit.MILLISECONDS);
                if (job != null && pcapWriter != null) {
                    pcapWriter.writePacket(job);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        // Drain any leftovers
        PacketJob job;
        while ((job = outputQueue.poll()) != null) {
            if (pcapWriter != null) pcapWriter.writePacket(job);
        }
    }

    // ════════════════════════════════════════════════════════════════════════
    // Rule management API
    // ════════════════════════════════════════════════════════════════════════

    public void blockIp(String ip)            { ruleManager.blockIp(ip); }
    public void unblockIp(String ip)          { ruleManager.unblockIp(ip); }
    public void blockApp(AppType app)         { ruleManager.blockApp(app); }
    public void blockApp(String appName)      {
        try { blockApp(AppType.valueOf(appName.toUpperCase())); }
        catch (IllegalArgumentException e) { log.warn("[DPIEngine] Unknown app: {}", appName); }
    }
    public void unblockApp(AppType app)       { ruleManager.unblockApp(app); }
    public void blockDomain(String domain)    { ruleManager.blockDomain(domain); }
    public void unblockDomain(String domain)  { ruleManager.unblockDomain(domain); }
    public boolean loadRules(String file)     { return ruleManager.loadRules(file); }
    public boolean saveRules(String file)     { return ruleManager.saveRules(file); }

    public RuleManager getRuleManager() { return ruleManager; }
    public DpiStats getStats()          { return stats; }
    public Config getConfig()           { return config; }

    // ════════════════════════════════════════════════════════════════════════
    // Reporting
    // ════════════════════════════════════════════════════════════════════════

    public String generateReport() {
        StringBuilder sb = new StringBuilder();

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    DPI ENGINE STATISTICS                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ PACKET STATISTICS                                             ║%n"));
        sb.append(String.format("║   Total Packets:      %12d                        ║%n", stats.totalPackets().get()));
        sb.append(String.format("║   Total Bytes:        %12d                        ║%n", stats.totalBytes().get()));
        sb.append(String.format("║   TCP Packets:        %12d                        ║%n", stats.tcpPackets().get()));
        sb.append(String.format("║   UDP Packets:        %12d                        ║%n", stats.udpPackets().get()));

        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ FILTERING STATISTICS                                          ║%n"));
        sb.append(String.format("║   Forwarded:          %12d                        ║%n", stats.forwardedPackets().get()));
        sb.append(String.format("║   Dropped/Blocked:    %12d                        ║%n", stats.droppedPackets().get()));

        long t = stats.totalPackets().get();
        if (t > 0) {
            double dropRate = 100.0 * stats.droppedPackets().get() / t;
            sb.append(String.format("║   Drop Rate:          %11.2f%%                        ║%n", dropRate));
        }

        // LB stats
        long lbRx = 0, lbTx = 0;
        for (LoadBalancer lb : loadBalancers) {
            var s = lb.getStats();
            lbRx += s.packetsReceived();
            lbTx += s.packetsDispatched();
        }
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ LOAD BALANCER STATISTICS                                      ║%n"));
        sb.append(String.format("║   LB Received:        %12d                        ║%n", lbRx));
        sb.append(String.format("║   LB Dispatched:      %12d                        ║%n", lbTx));

        // FP stats
        long fpProc = 0, fpFwd = 0, fpDrop = 0, fpConn = 0;
        for (FastPathProcessor fp : fastPaths) {
            var s = fp.getStats();
            fpProc += s.packetsProcessed();
            fpFwd  += s.packetsForwarded();
            fpDrop += s.packetsDropped();
            fpConn += s.connectionsTracked();
        }
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ FAST PATH STATISTICS                                          ║%n"));
        sb.append(String.format("║   FP Processed:       %12d                        ║%n", fpProc));
        sb.append(String.format("║   FP Forwarded:       %12d                        ║%n", fpFwd));
        sb.append(String.format("║   FP Dropped:         %12d                        ║%n", fpDrop));
        sb.append(String.format("║   Active Connections: %12d                        ║%n", fpConn));

        // Rule stats
        var rs = ruleManager.getStats();
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ BLOCKING RULES                                                ║%n"));
        sb.append(String.format("║   Blocked IPs:        %12d                        ║%n", rs.blockedIps()));
        sb.append(String.format("║   Blocked Apps:       %12d                        ║%n", rs.blockedApps()));
        sb.append(String.format("║   Blocked Domains:    %12d                        ║%n", rs.blockedDomains()));
        sb.append(String.format("║   Blocked Ports:      %12d                        ║%n", rs.blockedPorts()));
        sb.append("╚══════════════════════════════════════════════════════════════╝\n");

        return sb.toString();
    }

    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        Map<String, Long>  domainCounts = new HashMap<>();
        long totalClassified = 0;
        long totalUnknown = 0;

        for (FastPathProcessor fp : fastPaths) {
            fp.getConnectionTracker().forEach(conn -> {
                appCounts.merge(conn.getAppType(), 1L, Long::sum);
                if (conn.getSni() != null && !conn.getSni().isEmpty()) {
                    domainCounts.merge(conn.getSni(), 1L, Long::sum);
                }
            });
        }

        for (var e : appCounts.entrySet()) {
            if (e.getKey() == AppType.UNKNOWN) totalUnknown += e.getValue();
            else totalClassified += e.getValue();
        }

        long total = totalClassified + totalUnknown;
        double clsPct = total > 0 ? (100.0 * totalClassified / total) : 0;
        double unkPct = total > 0 ? (100.0 * totalUnknown / total) : 0;

        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Total Connections:    %10d                           ║%n", total));
        sb.append(String.format("║ Classified:           %10d (%.1f%%)                  ║%n", totalClassified, clsPct));
        sb.append(String.format("║ Unidentified:         %10d (%.1f%%)                  ║%n", totalUnknown, unkPct));

        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long finalTotal = total;
        appCounts.entrySet().stream()
                .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
                .forEach(e -> {
                    double pct = finalTotal > 0 ? (100.0 * e.getValue() / finalTotal) : 0;
                    int barLen = (int) (pct / 5);
                    String bar = "#".repeat(barLen);
                    sb.append(String.format("║ %-15s %8d %5.1f%% %-20s   ║%n",
                            e.getKey(), e.getValue(), pct, bar));
                });

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    // ────────────────────────────────────────────────────────────────────────

    private void printBanner() {
        int totalFps = config.numLoadBalancers() * config.fpsPerLb();
        log.info("""
                
                ╔══════════════════════════════════════════════════════════════╗
                ║                    DPI ENGINE v1.0 (Java)                     ║
                ║               Deep Packet Inspection System                   ║
                ╠══════════════════════════════════════════════════════════════╣
                ║ Configuration:                                                ║
                ║   Load Balancers:    {:3d}                                       ║
                ║   FPs per LB:        {:3d}                                       ║
                ║   Total FP threads:  {:3d}                                       ║
                ╚══════════════════════════════════════════════════════════════╝""",
                config.numLoadBalancers(), config.fpsPerLb(), totalFps);
    }
}
