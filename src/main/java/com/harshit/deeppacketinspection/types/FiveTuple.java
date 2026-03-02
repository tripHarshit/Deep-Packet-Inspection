package com.harshit.deeppacketinspection.types;

/**
 * Five-Tuple: Uniquely identifies a network connection/flow.
 * Uses int for IPs (unsigned 32-bit mapped) and applies {@code & 0xFFFF} for ports.
 *
 * @param srcIp    Source IP as raw 32-bit int (network byte order)
 * @param dstIp    Destination IP as raw 32-bit int
 * @param srcPort  Source port (unsigned 16-bit stored in int)
 * @param dstPort  Destination port (unsigned 16-bit stored in int)
 * @param protocol IP protocol number (TCP=6, UDP=17)
 */
public record FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {

    /**
     * Create the reverse tuple for bidirectional flow matching.
     */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    /**
     * Consistent hash used by the Load Balancer to assign flows to FastPath threads.
     * Mirrors the C++ FiveTupleHash using the boost-style hash_combine constant 0x9e3779b9.
     */
    @Override
    public int hashCode() {
        long h = 0;
        h ^= Integer.hashCode(srcIp)   + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(dstIp)   + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(srcPort) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(dstPort) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(protocol)+ 0x9e3779b9L + (h << 6) + (h >>> 2);
        return (int) h;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple ft)) return false;
        return srcIp == ft.srcIp && dstIp == ft.dstIp &&
                srcPort == ft.srcPort && dstPort == ft.dstPort &&
                protocol == ft.protocol;
    }

    /**
     * Pretty-print as "srcIP:srcPort -> dstIP:dstPort (PROTO)".
     */
    @Override
    public String toString() {
        return ipToString(srcIp) + ":" + (srcPort & 0xFFFF) +
                " -> " +
                ipToString(dstIp) + ":" + (dstPort & 0xFFFF) +
                " (" + (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") + ")";
    }

    /** Convert a raw 32-bit IP (little-endian stored by pcap) to dotted-decimal. */
    public static String ipToString(int ip) {
        return (ip & 0xFF) + "." +
                ((ip >> 8) & 0xFF) + "." +
                ((ip >> 16) & 0xFF) + "." +
                ((ip >> 24) & 0xFF);
    }

    /** Parse a dotted-decimal string back to raw 32-bit int. */
    public static int parseIp(String ip) {
        int result = 0;
        int octet = 0;
        int shift = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        result |= (octet << shift);
        return result;
    }
}
