package com.harshit.deeppacketinspection.service;

import com.harshit.deeppacketinspection.engine.DpiEngine;
import com.harshit.deeppacketinspection.engine.RuleManager;
import com.harshit.deeppacketinspection.types.AppType;
import com.harshit.deeppacketinspection.types.DpiStats;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Spring service that manages the lifecycle of the DPI Engine and exposes
 * higher-level operations for the REST controllers.
 */
@Service
public class DpiEngineService {

    private static final Logger log = LoggerFactory.getLogger(DpiEngineService.class);

    // Engine status
    public enum Status { IDLE, PROCESSING, ERROR }

    private volatile DpiEngine engine;
    private final AtomicReference<Status> status = new AtomicReference<>(Status.IDLE);
    private final AtomicReference<String> lastJobId   = new AtomicReference<>("-");
    private final AtomicReference<String> lastError   = new AtomicReference<>("");
    private final AtomicReference<Path>   lastOutputFile = new AtomicReference<>();
    private final AtomicReference<String> lastInputFileName = new AtomicReference<>("");
    private final ExecutorService asyncExecutor =
            Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "dpi-async");
                t.setDaemon(true);
                return t;
            });

    // ── Lifecycle ────────────────────────────────────────────────────────────

    @PostConstruct
    public void init() {
        engine = new DpiEngine(new DpiEngine.Config());
        engine.initialize();
        log.info("[DpiEngineService] DPI Engine initialised (idle, waiting for PCAP input)");
    }

    @PreDestroy
    public void shutdown() {
        engine.stop();
        asyncExecutor.shutdownNow();
        log.info("[DpiEngineService] DPI Engine stopped");
    }

    // ── PCAP processing ──────────────────────────────────────────────────────

    /**
     * Submit a PCAP file for async processing. Returns a job ID immediately.
     * Poll {@code /api/dpi/status} to check completion.
     */
    public String submitPcap(MultipartFile inputFile) throws IOException {
        if (status.get() == Status.PROCESSING) {
            throw new IllegalStateException("Engine is already processing a job. Wait for it to finish.");
        }

        // Write upload to a temp file (Pcap4j needs a real file path)
        Path tmpInput  = Files.createTempFile("dpi-in-",  ".pcap");
        Path tmpOutput = Files.createTempFile("dpi-out-", ".pcap");
        inputFile.transferTo(tmpInput.toFile());

        // Track output file for download
        lastOutputFile.set(tmpOutput);
        lastInputFileName.set(inputFile.getOriginalFilename() != null
                ? inputFile.getOriginalFilename().replace(".pcap", "_filtered.pcap")
                : "output.pcap");

        String jobId = UUID.randomUUID().toString().substring(0, 8);
        lastJobId.set(jobId);
        lastError.set("");
        status.set(Status.PROCESSING);

        log.info("[DpiEngineService] Job {} started – input: {}", jobId, tmpInput);

        asyncExecutor.submit(() -> {
            try {
                // Save current rules before re-creating engine
                RuleManager oldRules = engine.getRuleManager();

                // Re-initialize engine for fresh run
                engine.stop();
                engine = new DpiEngine(engine.getConfig());
                engine.initialize();

                // Restore rules into the new engine
                engine.getRuleManager().copyFrom(oldRules);

                boolean ok = engine.processFile(tmpInput.toString(), tmpOutput.toString());
                status.set(ok ? Status.IDLE : Status.ERROR);
                log.info("[DpiEngineService] Job {} finished – status: {}", jobId, status.get());
            } catch (Exception e) {
                lastError.set(e.getMessage());
                status.set(Status.ERROR);
                log.error("[DpiEngineService] Job {} failed", jobId, e);
            } finally {
                silentDelete(tmpInput);
                // Keep output for download; could clean up here if not needed
            }
        });

        return jobId;
    }

    /**
     * Process a PCAP from the local filesystem (CLI / existing file path).
     */
    public String submitPcapPath(String inputPath, String outputPath) {
        if (status.get() == Status.PROCESSING) {
            throw new IllegalStateException("Engine is already processing a job.");
        }

        String jobId = UUID.randomUUID().toString().substring(0, 8);
        lastJobId.set(jobId);
        lastError.set("");
        status.set(Status.PROCESSING);

        asyncExecutor.submit(() -> {
            try {
                // Save current rules before re-creating engine
                RuleManager oldRules = engine.getRuleManager();

                engine.stop();
                engine = new DpiEngine(engine.getConfig());
                engine.initialize();

                // Restore rules into the new engine
                engine.getRuleManager().copyFrom(oldRules);

                boolean ok = engine.processFile(inputPath, outputPath);
                status.set(ok ? Status.IDLE : Status.ERROR);
            } catch (Exception e) {
                lastError.set(e.getMessage());
                status.set(Status.ERROR);
            }
        });

        return jobId;
    }

    // ── Stats / Reports ──────────────────────────────────────────────────────

    public Map<String, Object> getStatsMap() {
        DpiStats s = engine.getStats();
        var rs = engine.getRuleManager().getStats();
        return Map.of(
            "totalPackets",    s.totalPackets().get(),
            "totalBytes",      s.totalBytes().get(),
            "tcpPackets",      s.tcpPackets().get(),
            "udpPackets",      s.udpPackets().get(),
            "otherPackets",    s.otherPackets().get(),
            "forwarded",       s.forwardedPackets().get(),
            "dropped",         s.droppedPackets().get(),
            "activeConnections", s.activeConnections().get(),
            "rules", Map.of(
                "blockedIps",     rs.blockedIps(),
                "blockedApps",    rs.blockedApps(),
                "blockedDomains", rs.blockedDomains(),
                "blockedPorts",   rs.blockedPorts()
            )
        );
    }

    public Map<String, Object> getStatusMap() {
        return Map.of(
            "status",  status.get().name(),
            "lastJobId", lastJobId.get(),
            "lastError", lastError.get()
        );
    }

    public String getReport()               { return engine.generateReport(); }
    public String getClassificationReport() { return engine.generateClassificationReport(); }

    /**
     * Returns the path to the last processed output PCAP, or null if none exists.
     */
    public Path getLastOutputFile() {
        Path p = lastOutputFile.get();
        return (p != null && Files.exists(p) && Files.isReadable(p)) ? p : null;
    }

    /** Original filename (with _filtered suffix) for Content-Disposition header. */
    public String getLastOutputFileName() {
        String name = lastInputFileName.get();
        return (name != null && !name.isBlank()) ? name : "output.pcap";
    }

    // ── Rule management (delegated to DpiEngine) ─────────────────────────────

    public void blockIp(String ip)          { engine.blockIp(ip); }
    public void unblockIp(String ip)        { engine.unblockIp(ip); }
    public void blockApp(String app)        { engine.blockApp(app); }
    public void unblockApp(String app) {
        try { engine.unblockApp(AppType.valueOf(app.toUpperCase())); }
        catch (IllegalArgumentException e) { throw new IllegalArgumentException("Unknown app: " + app); }
    }
    public void blockDomain(String domain)  { engine.blockDomain(domain); }
    public void unblockDomain(String domain){ engine.unblockDomain(domain); }
    public void blockPort(int port)         { engine.getRuleManager().blockPort(port); }
    public void unblockPort(int port)       { engine.getRuleManager().unblockPort(port); }
    public void clearAllRules()             { engine.getRuleManager().clearAll(); }

    public Map<String, Object> getAllRules() {
        RuleManager rm = engine.getRuleManager();
        return Map.of(
            "blockedIps",     rm.getBlockedIps(),
            "blockedApps",    rm.getBlockedApps().stream().map(Enum::name).toList(),
            "blockedDomains", rm.getBlockedDomains()
        );
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static void silentDelete(Path p) {
        try { Files.deleteIfExists(p); } catch (IOException ignored) {}
    }
}
