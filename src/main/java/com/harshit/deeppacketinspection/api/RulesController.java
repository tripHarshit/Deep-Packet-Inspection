package com.harshit.deeppacketinspection.api;

import com.harshit.deeppacketinspection.service.DpiEngineService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * REST controller for managing DPI blocking rules at runtime.
 *
 * <pre>
 *   GET    /api/rules                    List all current rules
 *   DELETE /api/rules                    Clear ALL rules
 *
 *   POST   /api/rules/ip                 Block an IP address
 *   DELETE /api/rules/ip/{ip}            Unblock an IP address
 *
 *   POST   /api/rules/domain             Block a domain (supports *.example.com)
 *   DELETE /api/rules/domain/{domain}    Unblock a domain
 *
 *   POST   /api/rules/app                Block an application type
 *   DELETE /api/rules/app/{app}          Unblock an application type
 *
 *   POST   /api/rules/port               Block a port number
 *   DELETE /api/rules/port/{port}        Unblock a port number
 * </pre>
 *
 * All rule changes take effect on the next processed packet (thread-safe).
 */
@RestController
@RequestMapping("/api/rules")
public class RulesController {

    private final DpiEngineService engineService;

    public RulesController(DpiEngineService engineService) {
        this.engineService = engineService;
    }

    // ── List / Clear All ──────────────────────────────────────────────────────

    /**
     * List all currently active blocking rules.
     *
     * <pre>
     *   curl http://localhost:8080/api/rules
     * </pre>
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> getAllRules() {
        return ResponseEntity.ok(engineService.getAllRules());
    }

    /**
     * Clear every rule (IP, app, domain, port).
     *
     * <pre>
     *   curl -X DELETE http://localhost:8080/api/rules
     * </pre>
     */
    @DeleteMapping
    public ResponseEntity<Map<String, Object>> clearAll() {
        engineService.clearAllRules();
        return ResponseEntity.ok(Map.of("message", "All rules cleared"));
    }

    // ── IP rules ─────────────────────────────────────────────────────────────

    /**
     * Block an IP address. Body: {@code {"ip":"1.2.3.4"}}
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/ip \
     *        -H "Content-Type: application/json" \
     *        -d '{"ip":"8.8.8.8"}'
     * </pre>
     */
    @PostMapping("/ip")
    public ResponseEntity<Map<String, Object>> blockIp(@RequestBody Map<String, String> body) {
        String ip = body.get("ip");
        if (ip == null || ip.isBlank())
            return ResponseEntity.badRequest().body(Map.of("error", "ip field is required"));
        try {
            engineService.blockIp(ip);
            return ResponseEntity.ok(Map.of("message", "Blocked IP: " + ip));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Unblock an IP address.
     *
     * <pre>
     *   curl -X DELETE http://localhost:8080/api/rules/ip/8.8.8.8
     * </pre>
     */
    @DeleteMapping("/ip/{ip}")
    public ResponseEntity<Map<String, Object>> unblockIp(@PathVariable String ip) {
        try {
            engineService.unblockIp(ip);
            return ResponseEntity.ok(Map.of("message", "Unblocked IP: " + ip));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    // ── Domain rules ──────────────────────────────────────────────────────────

    /**
     * Block a domain. Supports wildcards: {@code *.example.com}.
     * Body: {@code {"domain":"ads.tracking.com"}}
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/domain \
     *        -H "Content-Type: application/json" \
     *        -d '{"domain":"*.doubleclick.net"}'
     * </pre>
     */
    @PostMapping("/domain")
    public ResponseEntity<Map<String, Object>> blockDomain(@RequestBody Map<String, String> body) {
        String domain = body.get("domain");
        if (domain == null || domain.isBlank())
            return ResponseEntity.badRequest().body(Map.of("error", "domain field is required"));
        engineService.blockDomain(domain);
        return ResponseEntity.ok(Map.of("message", "Blocked domain: " + domain));
    }

    /**
     * Unblock a domain. For path variables that contain dots, the full domain
     * can also be sent as a query param: {@code ?domain=ads.example.com}
     *
     * <pre>
     *   curl -X DELETE "http://localhost:8080/api/rules/domain?domain=ads.example.com"
     * </pre>
     */
    @DeleteMapping("/domain")
    public ResponseEntity<Map<String, Object>> unblockDomainQuery(
            @RequestParam("domain") String domain) {
        engineService.unblockDomain(domain);
        return ResponseEntity.ok(Map.of("message", "Unblocked domain: " + domain));
    }

    // ── App rules ─────────────────────────────────────────────────────────────

    /**
     * Block an application type by name (case-insensitive).
     * Valid values: YOUTUBE, NETFLIX, TIKTOK, FACEBOOK, INSTAGRAM, TWITTER,
     *               GOOGLE, AMAZON, MICROSOFT, APPLE, WHATSAPP, TELEGRAM,
     *               SPOTIFY, ZOOM, DISCORD, GITHUB, CLOUDFLARE, QUIC, DNS, HTTP, HTTPS, TLS
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/app \
     *        -H "Content-Type: application/json" \
     *        -d '{"app":"YOUTUBE"}'
     * </pre>
     */
    @PostMapping("/app")
    public ResponseEntity<Map<String, Object>> blockApp(@RequestBody Map<String, String> body) {
        String app = body.get("app");
        if (app == null || app.isBlank())
            return ResponseEntity.badRequest().body(Map.of("error", "app field is required"));
        try {
            engineService.blockApp(app);
            return ResponseEntity.ok(Map.of("message", "Blocked app: " + app.toUpperCase()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Unblock an application type.
     *
     * <pre>
     *   curl -X DELETE http://localhost:8080/api/rules/app/YOUTUBE
     * </pre>
     */
    @DeleteMapping("/app/{app}")
    public ResponseEntity<Map<String, Object>> unblockApp(@PathVariable String app) {
        try {
            engineService.unblockApp(app);
            return ResponseEntity.ok(Map.of("message", "Unblocked app: " + app.toUpperCase()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    // ── Port rules ────────────────────────────────────────────────────────────

    /**
     * Block a TCP/UDP port number.
     * Body: {@code {"port":443}}
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/port \
     *        -H "Content-Type: application/json" \
     *        -d '{"port":443}'
     * </pre>
     */
    @PostMapping("/port")
    public ResponseEntity<Map<String, Object>> blockPort(@RequestBody Map<String, Object> body) {
        Object portVal = body.get("port");
        if (portVal == null)
            return ResponseEntity.badRequest().body(Map.of("error", "port field is required"));
        try {
            int port = Integer.parseInt(portVal.toString());
            if (port < 1 || port > 65535)
                return ResponseEntity.badRequest().body(Map.of("error", "Port must be 1-65535"));
            engineService.blockPort(port);
            return ResponseEntity.ok(Map.of("message", "Blocked port: " + port));
        } catch (NumberFormatException e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Port must be a number"));
        }
    }

    /**
     * Unblock a port.
     *
     * <pre>
     *   curl -X DELETE http://localhost:8080/api/rules/port/443
     * </pre>
     */
    @DeleteMapping("/port/{port}")
    public ResponseEntity<Map<String, Object>> unblockPort(@PathVariable int port) {
        if (port < 1 || port > 65535)
            return ResponseEntity.badRequest().body(Map.of("error", "Port must be 1-65535"));
        engineService.unblockPort(port);
        return ResponseEntity.ok(Map.of("message", "Unblocked port: " + port));
    }

    // ── Convenience endpoints (unified block / unblock / list) ───────────────

    /**
     * Generic block endpoint. Body: {@code {"type":"ip|domain|app|port", "value":"..."}}
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/block \
     *        -H "Content-Type: application/json" \
     *        -d '{"type":"ip","value":"192.168.1.100"}'
     * </pre>
     */
    @PostMapping("/block")
    public ResponseEntity<Map<String, Object>> blockGeneric(@RequestBody Map<String, String> body) {
        String type  = body.get("type");
        String value = body.get("value");
        if (type == null || type.isBlank() || value == null || value.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Both 'type' and 'value' fields are required"));
        }
        try {
            return switch (type.toLowerCase()) {
                case "ip" -> {
                    engineService.blockIp(value);
                    yield ResponseEntity.ok(Map.of("message", "Blocked IP: " + value));
                }
                case "domain" -> {
                    engineService.blockDomain(value);
                    yield ResponseEntity.ok(Map.of("message", "Blocked domain: " + value));
                }
                case "app" -> {
                    engineService.blockApp(value);
                    yield ResponseEntity.ok(Map.of("message", "Blocked app: " + value.toUpperCase()));
                }
                case "port" -> {
                    engineService.blockPort(Integer.parseInt(value));
                    yield ResponseEntity.ok(Map.of("message", "Blocked port: " + value));
                }
                default -> ResponseEntity.badRequest().body(Map.of("error", "Unknown type: " + type + ". Use ip, domain, app, or port."));
            };
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Generic unblock endpoint. Body: {@code {"type":"ip|domain|app|port", "value":"..."}}
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/unblock \
     *        -H "Content-Type: application/json" \
     *        -d '{"type":"ip","value":"192.168.1.100"}'
     * </pre>
     */
    @PostMapping("/unblock")
    public ResponseEntity<Map<String, Object>> unblockGeneric(@RequestBody Map<String, String> body) {
        String type  = body.get("type");
        String value = body.get("value");
        if (type == null || type.isBlank() || value == null || value.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Both 'type' and 'value' fields are required"));
        }
        try {
            return switch (type.toLowerCase()) {
                case "ip" -> {
                    engineService.unblockIp(value);
                    yield ResponseEntity.ok(Map.of("message", "Unblocked IP: " + value));
                }
                case "domain" -> {
                    engineService.unblockDomain(value);
                    yield ResponseEntity.ok(Map.of("message", "Unblocked domain: " + value));
                }
                case "app" -> {
                    engineService.unblockApp(value);
                    yield ResponseEntity.ok(Map.of("message", "Unblocked app: " + value.toUpperCase()));
                }
                case "port" -> {
                    engineService.unblockPort(Integer.parseInt(value));
                    yield ResponseEntity.ok(Map.of("message", "Unblocked port: " + value));
                }
                default -> ResponseEntity.badRequest().body(Map.of("error", "Unknown type: " + type + ". Use ip, domain, app, or port."));
            };
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * List all rules (alias for GET /api/rules).
     *
     * <pre>
     *   curl http://localhost:8080/api/rules/list
     * </pre>
     */
    @GetMapping("/list")
    public ResponseEntity<Map<String, Object>> listRules() {
        return ResponseEntity.ok(engineService.getAllRules());
    }

    // ── Bulk block / unblock ──────────────────────────────────────────────────

    /**
     * Block multiple rules in a single request.
     * Body contains optional arrays: ips, domains, apps, ports.
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/block-bulk \
     *        -H "Content-Type: application/json" \
     *        -d '{
     *              "ips": ["8.8.8.8", "1.1.1.1", "192.168.1.100"],
     *              "domains": ["*.doubleclick.net", "ads.tracking.com"],
     *              "apps": ["YOUTUBE", "TIKTOK", "NETFLIX"],
     *              "ports": [443, 8080, 53]
     *            }'
     * </pre>
     */
    @PostMapping("/block-bulk")
    public ResponseEntity<Map<String, Object>> blockBulk(@RequestBody Map<String, Object> body) {
        List<String> applied = new ArrayList<>();
        List<String> errors  = new ArrayList<>();

        // IPs
        if (body.containsKey("ips") && body.get("ips") instanceof List<?> ipList) {
            for (Object item : ipList) {
                try {
                    engineService.blockIp(item.toString());
                    applied.add("Blocked IP: " + item);
                } catch (Exception e) { errors.add("IP '" + item + "': " + e.getMessage()); }
            }
        }

        // Domains
        if (body.containsKey("domains") && body.get("domains") instanceof List<?> domainList) {
            for (Object item : domainList) {
                try {
                    engineService.blockDomain(item.toString());
                    applied.add("Blocked domain: " + item);
                } catch (Exception e) { errors.add("Domain '" + item + "': " + e.getMessage()); }
            }
        }

        // Apps
        if (body.containsKey("apps") && body.get("apps") instanceof List<?> appList) {
            for (Object item : appList) {
                try {
                    engineService.blockApp(item.toString());
                    applied.add("Blocked app: " + item.toString().toUpperCase());
                } catch (Exception e) { errors.add("App '" + item + "': " + e.getMessage()); }
            }
        }

        // Ports
        if (body.containsKey("ports") && body.get("ports") instanceof List<?> portList) {
            for (Object item : portList) {
                try {
                    int port = Integer.parseInt(item.toString());
                    if (port < 1 || port > 65535) { errors.add("Port " + port + ": out of range"); continue; }
                    engineService.blockPort(port);
                    applied.add("Blocked port: " + port);
                } catch (NumberFormatException e) { errors.add("Port '" + item + "': not a number"); }
            }
        }

        return ResponseEntity.ok(Map.of(
            "appliedCount", applied.size(),
            "applied", applied,
            "errorCount", errors.size(),
            "errors", errors
        ));
    }

    /**
     * Unblock multiple rules in a single request.
     * Body format is the same as block-bulk.
     *
     * <pre>
     *   curl -X POST http://localhost:8080/api/rules/unblock-bulk \
     *        -H "Content-Type: application/json" \
     *        -d '{
     *              "ips": ["8.8.8.8"],
     *              "domains": ["*.doubleclick.net"],
     *              "apps": ["YOUTUBE"],
     *              "ports": [443]
     *            }'
     * </pre>
     */
    @PostMapping("/unblock-bulk")
    public ResponseEntity<Map<String, Object>> unblockBulk(@RequestBody Map<String, Object> body) {
        List<String> applied = new ArrayList<>();
        List<String> errors  = new ArrayList<>();

        if (body.containsKey("ips") && body.get("ips") instanceof List<?> ipList) {
            for (Object item : ipList) {
                try {
                    engineService.unblockIp(item.toString());
                    applied.add("Unblocked IP: " + item);
                } catch (Exception e) { errors.add("IP '" + item + "': " + e.getMessage()); }
            }
        }

        if (body.containsKey("domains") && body.get("domains") instanceof List<?> domainList) {
            for (Object item : domainList) {
                try {
                    engineService.unblockDomain(item.toString());
                    applied.add("Unblocked domain: " + item);
                } catch (Exception e) { errors.add("Domain '" + item + "': " + e.getMessage()); }
            }
        }

        if (body.containsKey("apps") && body.get("apps") instanceof List<?> appList) {
            for (Object item : appList) {
                try {
                    engineService.unblockApp(item.toString());
                    applied.add("Unblocked app: " + item.toString().toUpperCase());
                } catch (Exception e) { errors.add("App '" + item + "': " + e.getMessage()); }
            }
        }

        if (body.containsKey("ports") && body.get("ports") instanceof List<?> portList) {
            for (Object item : portList) {
                try {
                    int port = Integer.parseInt(item.toString());
                    engineService.unblockPort(port);
                    applied.add("Unblocked port: " + port);
                } catch (NumberFormatException e) { errors.add("Port '" + item + "': not a number"); }
            }
        }

        return ResponseEntity.ok(Map.of(
            "appliedCount", applied.size(),
            "applied", applied,
            "errorCount", errors.size(),
            "errors", errors
        ));
    }
}
