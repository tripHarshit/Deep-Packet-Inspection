package com.harshit.deeppacketinspection.engine;

import com.harshit.deeppacketinspection.types.AppType;
import com.harshit.deeppacketinspection.types.FiveTuple;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Thread-safe Rule Manager – mirrors the C++ RuleManager.
 * <p>
 * Supports blocking by IP, Application, Domain (with wildcards), and Port.
 * Uses concurrent collections so FP threads can read concurrently while rules
 * are modified from the main thread.
 */
public class RuleManager {

    private static final Logger log = LoggerFactory.getLogger(RuleManager.class);

    private final Set<Integer> blockedIps      = ConcurrentHashMap.newKeySet();
    private final Set<AppType> blockedApps     = ConcurrentHashMap.newKeySet();
    private final Set<String>  blockedDomains  = ConcurrentHashMap.newKeySet();
    private final List<String> domainPatterns  = new CopyOnWriteArrayList<>();
    private final Set<Integer> blockedPorts    = ConcurrentHashMap.newKeySet();

    // ════════════════════════════════════════════════════════════════════════
    // IP blocking
    // ════════════════════════════════════════════════════════════════════════

    public void blockIp(int ip)              { blockedIps.add(ip); log.info("[RuleManager] Blocked IP: {}", FiveTuple.ipToString(ip)); }
    public void blockIp(String ip)           { blockIp(FiveTuple.parseIp(ip)); }
    public void unblockIp(int ip)            { blockedIps.remove(ip); log.info("[RuleManager] Unblocked IP: {}", FiveTuple.ipToString(ip)); }
    public void unblockIp(String ip)         { unblockIp(FiveTuple.parseIp(ip)); }
    public boolean isIpBlocked(int ip)       { return blockedIps.contains(ip); }
    public List<String> getBlockedIps()      { return blockedIps.stream().map(FiveTuple::ipToString).toList(); }

    // ════════════════════════════════════════════════════════════════════════
    // App blocking
    // ════════════════════════════════════════════════════════════════════════

    public void blockApp(AppType app)        { blockedApps.add(app); log.info("[RuleManager] Blocked app: {}", app); }
    public void unblockApp(AppType app)      { blockedApps.remove(app); log.info("[RuleManager] Unblocked app: {}", app); }
    public boolean isAppBlocked(AppType app) { return blockedApps.contains(app); }
    public List<AppType> getBlockedApps()    { return List.copyOf(blockedApps); }

    // ════════════════════════════════════════════════════════════════════════
    // Domain blocking (supports *.example.com wildcards)
    // ════════════════════════════════════════════════════════════════════════

    public void blockDomain(String domain) {
        if (domain.contains("*")) {
            domainPatterns.add(domain);
        } else {
            blockedDomains.add(domain);
        }
        log.info("[RuleManager] Blocked domain: {}", domain);
    }

    public void unblockDomain(String domain) {
        if (domain.contains("*")) {
            domainPatterns.remove(domain);
        } else {
            blockedDomains.remove(domain);
        }
        log.info("[RuleManager] Unblocked domain: {}", domain);
    }

    public boolean isDomainBlocked(String domain) {
        if (blockedDomains.contains(domain)) return true;

        String lower = domain.toLowerCase();
        for (String pattern : domainPatterns) {
            if (domainMatchesPattern(lower, pattern.toLowerCase())) return true;
        }
        return false;
    }

    public List<String> getBlockedDomains() {
        List<String> all = new ArrayList<>(blockedDomains);
        all.addAll(domainPatterns);
        return all;
    }

    // ════════════════════════════════════════════════════════════════════════
    // Port blocking
    // ════════════════════════════════════════════════════════════════════════

    public void blockPort(int port)          { blockedPorts.add(port & 0xFFFF); log.info("[RuleManager] Blocked port: {}", port); }
    public void unblockPort(int port)        { blockedPorts.remove(port & 0xFFFF); }
    public boolean isPortBlocked(int port)   { return blockedPorts.contains(port & 0xFFFF); }

    // ════════════════════════════════════════════════════════════════════════
    // Combined check
    // ════════════════════════════════════════════════════════════════════════

    public record BlockReason(Type type, String detail) {
        public enum Type { IP, APP, DOMAIN, PORT }
    }

    /** Returns the reason for blocking, or null if allowed. */
    public BlockReason shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        if (isIpBlocked(srcIp))
            return new BlockReason(BlockReason.Type.IP, FiveTuple.ipToString(srcIp));
        if (isPortBlocked(dstPort))
            return new BlockReason(BlockReason.Type.PORT, String.valueOf(dstPort & 0xFFFF));
        if (isAppBlocked(app))
            return new BlockReason(BlockReason.Type.APP, app.name());
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain))
            return new BlockReason(BlockReason.Type.DOMAIN, domain);
        return null;
    }

    // ════════════════════════════════════════════════════════════════════════
    // Persistence
    // ════════════════════════════════════════════════════════════════════════

    public boolean saveRules(String filename) {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("[BLOCKED_IPS]");
            for (String ip : getBlockedIps()) pw.println(ip);

            pw.println("\n[BLOCKED_APPS]");
            for (AppType app : getBlockedApps()) pw.println(app.name());

            pw.println("\n[BLOCKED_DOMAINS]");
            for (String d : getBlockedDomains()) pw.println(d);

            pw.println("\n[BLOCKED_PORTS]");
            for (int p : blockedPorts) pw.println(p);

            log.info("[RuleManager] Rules saved to: {}", filename);
            return true;
        } catch (IOException e) {
            log.error("[RuleManager] Failed to save rules", e);
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String line;
            String section = "";
            while ((line = br.readLine()) != null) {
                if (line.isBlank()) continue;
                if (line.startsWith("[")) { section = line; continue; }

                switch (section) {
                    case "[BLOCKED_IPS]"     -> blockIp(line);
                    case "[BLOCKED_APPS]"    -> {
                        try { blockApp(AppType.valueOf(line)); } catch (Exception ignored) {}
                    }
                    case "[BLOCKED_DOMAINS]" -> blockDomain(line);
                    case "[BLOCKED_PORTS]"   -> blockPort(Integer.parseInt(line.trim()));
                }
            }
            log.info("[RuleManager] Rules loaded from: {}", filename);
            return true;
        } catch (IOException e) {
            log.error("[RuleManager] Failed to load rules", e);
            return false;
        }
    }

    public void clearAll() {
        blockedIps.clear();
        blockedApps.clear();
        blockedDomains.clear();
        domainPatterns.clear();
        blockedPorts.clear();
        log.info("[RuleManager] All rules cleared");
    }

    /**
     * Copy all rules from another RuleManager into this one (additive).
     * Used to preserve rules when the DPI engine is re-created between jobs.
     */
    public void copyFrom(RuleManager other) {
        other.blockedIps.forEach(this.blockedIps::add);
        other.blockedApps.forEach(this.blockedApps::add);
        other.blockedDomains.forEach(this.blockedDomains::add);
        other.domainPatterns.forEach(dp -> { if (!this.domainPatterns.contains(dp)) this.domainPatterns.add(dp); });
        other.blockedPorts.forEach(this.blockedPorts::add);
        log.info("[RuleManager] Copied rules: {} IPs, {} apps, {} domains, {} ports",
                blockedIps.size(), blockedApps.size(),
                blockedDomains.size() + domainPatterns.size(), blockedPorts.size());
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) {}

    public RuleStats getStats() {
        return new RuleStats(blockedIps.size(), blockedApps.size(),
                blockedDomains.size() + domainPatterns.size(), blockedPorts.size());
    }

    // ────────────────────────────────────────────────────────────────────────
    // Helpers
    // ────────────────────────────────────────────────────────────────────────

    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // .example.com
            if (domain.endsWith(suffix)) return true;
            // bare domain match: example.com matches *.example.com
            return domain.equals(pattern.substring(2));
        }
        return false;
    }
}
