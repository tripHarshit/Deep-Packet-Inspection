package com.harshit.deeppacketinspection.api;

import com.harshit.deeppacketinspection.service.DpiEngineService;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

/**
 * REST controller for DPI engine operations.
 *
 * <pre>
 *   POST   /api/dpi/process          Upload a .pcap file and process it (async)
 *   POST   /api/dpi/process-path     Process a local file by absolute path
 *   GET    /api/dpi/status           Engine status + last job ID
 *   GET    /api/dpi/stats            Live packet/flow statistics (JSON)
 *   GET    /api/dpi/report           Full text traffic statistics report
 *   GET    /api/dpi/classification   Application classification breakdown
 * </pre>
 */
@RestController
@RequestMapping("/api/dpi")
public class DpiController {

    private final DpiEngineService engineService;

    public DpiController(DpiEngineService engineService) {
        this.engineService = engineService;
    }

    // ── Process a PCAP upload ────────────────────────────────────────────────

    /**
     * Upload and process a PCAP file asynchronously.
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/dpi/process \
     *        -F "file=@/path/to/capture.pcap"
     * </pre>
     */
    @PostMapping(value = "/process", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<Map<String, Object>> processPcap(
            @RequestParam("file") MultipartFile file) {

        if (file.isEmpty()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Uploaded file is empty"));
        }
        if (!file.getOriginalFilename().endsWith(".pcap")) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Only .pcap files are supported"));
        }

        try {
            String jobId = engineService.submitPcap(file);
            return ResponseEntity.accepted().body(Map.of(
                "jobId",   jobId,
                "message", "PCAP processing started. Poll /api/dpi/status for progress.",
                "file",    file.getOriginalFilename(),
                "sizeBytes", file.getSize()
            ));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(409)
                    .body(Map.of("error", e.getMessage()));
        } catch (IOException e) {
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", "Failed to store upload: " + e.getMessage()));
        }
    }

    /**
     * Process a PCAP file already present on the server's filesystem.
     *
     * <pre>
     *   curl -X POST "http://localhost:8080/api/dpi/process-path" \
     *        -H "Content-Type: application/json" \
     *        -d '{"inputPath":"/tmp/capture.pcap","outputPath":"/tmp/out.pcap"}'
     * </pre>
     */
    @PostMapping("/process-path")
    public ResponseEntity<Map<String, Object>> processPath(
            @RequestBody Map<String, String> body) {

        String inputPath  = body.get("inputPath");
        String outputPath = body.getOrDefault("outputPath", inputPath.replace(".pcap", "_out.pcap"));

        if (inputPath == null || inputPath.isBlank()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "inputPath is required"));
        }

        try {
            String jobId = engineService.submitPcapPath(inputPath, outputPath);
            return ResponseEntity.accepted().body(Map.of(
                "jobId",      jobId,
                "inputPath",  inputPath,
                "outputPath", outputPath,
                "message",    "Processing started. Poll /api/dpi/status for progress."
            ));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(409)
                    .body(Map.of("error", e.getMessage()));
        }
    }

    // ── Status ───────────────────────────────────────────────────────────────

    /**
     * Get the current engine status.
     *
     * <pre>
     *   curl http://localhost:8080/api/dpi/status
     * </pre>
     * Returns: {@code {"status":"IDLE"|"PROCESSING"|"ERROR", "lastJobId":"...", "lastError":"..."}}
     */
    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getStatus() {
        return ResponseEntity.ok(engineService.getStatusMap());
    }

    // ── Stats ────────────────────────────────────────────────────────────────

    /**
     * Get live packet/flow/rule counters as JSON.
     *
     * <pre>
     *   curl http://localhost:8080/api/dpi/stats
     * </pre>
     */
    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getStats() {
        return ResponseEntity.ok(engineService.getStatsMap());
    }

    // ── Reports ──────────────────────────────────────────────────────────────

    /**
     * Full ASCII traffic statistics report.
     *
     * <pre>
     *   curl http://localhost:8080/api/dpi/report
     * </pre>
     */
    @GetMapping(value = "/report", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> getReport() {
        return ResponseEntity.ok(engineService.getReport());
    }

    /**
     * Application classification breakdown.
     *
     * <pre>
     *   curl http://localhost:8080/api/dpi/classification
     * </pre>
     */
    @GetMapping(value = "/classification", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> getClassification() {
        return ResponseEntity.ok(engineService.getClassificationReport());
    }

    // ── Output download ──────────────────────────────────────────────────────

    /**
     * Download the filtered output PCAP from the last processed job.
     *
     * <pre>
     *   curl -O http://localhost:8080/api/dpi/output
     * </pre>
     *
     * In Postman: GET this URL → click "Save Response" → "Save to a file".
     */
    @GetMapping("/output")
    public ResponseEntity<?> downloadOutput() {
        Path outputPath = engineService.getLastOutputFile();
        if (outputPath == null) {
            return ResponseEntity.status(404)
                    .body(Map.of("error", "No output file available. Process a PCAP first."));
        }

        Resource resource = new FileSystemResource(outputPath);
        String filename = engineService.getLastOutputFileName();

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }
}
