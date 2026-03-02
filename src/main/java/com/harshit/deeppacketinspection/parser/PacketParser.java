package com.harshit.deeppacketinspection.parser;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Manual packet parser – mirrors the C++ PacketParser.
 * Parses Ethernet → IPv4 → TCP/UDP layers using {@link ByteBuffer} with BIG_ENDIAN order.
 */
public class PacketParser {

    // ── Protocol constants ───────────────────────────────────────────────────
    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_IPV6 = 0x86DD;
    public static final int ETHERTYPE_ARP  = 0x0806;

    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP  = 6;
    public static final int PROTO_UDP  = 17;

    // TCP flag masks
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    private static final int ETH_HEADER_LEN     = 14;
    private static final int MIN_IP_HEADER_LEN  = 20;
    private static final int MIN_TCP_HEADER_LEN = 20;
    private static final int UDP_HEADER_LEN     = 8;

    // ── Parsed result ────────────────────────────────────────────────────────
    /** Holds the parsed packet metadata — mutable, reusable. */
    public static class ParsedPacket {
        // Timestamps from PCAP header
        public long timestampSec;
        public long timestampUsec;

        // Ethernet
        public String srcMac;
        public String dstMac;
        public int etherType;

        // IP
        public boolean hasIp;
        public int ipVersion;
        public int srcIp;   // raw 32-bit
        public int dstIp;   // raw 32-bit
        public int protocol;
        public int ttl;

        // Transport
        public boolean hasTcp;
        public boolean hasUdp;
        public int srcPort;   // unsigned 16-bit stored in int
        public int dstPort;

        // TCP-specific
        public int tcpFlags;
        public long seqNumber;
        public long ackNumber;

        // Payload
        public int payloadOffset;  // offset inside the raw byte[]
        public int payloadLength;
    }

    // ── Public API ───────────────────────────────────────────────────────────

    /**
     * Parse a raw packet byte array into a {@link ParsedPacket}.
     *
     * @param raw    full packet bytes (starting at Ethernet header)
     * @param length usable length of the array
     * @param result pre-allocated result object (avoids GC pressure)
     * @return true if at least the Ethernet header was parsed successfully
     */
    public static boolean parse(byte[] raw, int length, ParsedPacket result) {
        resetResult(result);

        if (length < ETH_HEADER_LEN) return false;

        ByteBuffer buf = ByteBuffer.wrap(raw, 0, length).order(ByteOrder.BIG_ENDIAN);
        int offset = 0;

        // ── Ethernet ──
        result.dstMac = macToString(raw, offset);
        result.srcMac = macToString(raw, offset + 6);
        result.etherType = buf.getShort(12) & 0xFFFF;
        offset = ETH_HEADER_LEN;

        // ── IPv4 ──
        if (result.etherType != ETHERTYPE_IPV4) return true; // valid Ethernet but not IPv4

        if (length < offset + MIN_IP_HEADER_LEN) return false;
        int versionIhl = raw[offset] & 0xFF;
        result.ipVersion = (versionIhl >> 4) & 0x0F;
        if (result.ipVersion != 4) return false;

        int ihl = versionIhl & 0x0F;
        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || length < offset + ipHeaderLen) return false;

        result.ttl = raw[offset + 8] & 0xFF;
        result.protocol = raw[offset + 9] & 0xFF;
        result.srcIp = buf.getInt(offset + 12);
        result.dstIp = buf.getInt(offset + 16);
        result.hasIp = true;
        offset += ipHeaderLen;

        // ── TCP ──
        if (result.protocol == PROTO_TCP) {
            if (length < offset + MIN_TCP_HEADER_LEN) return false;

            result.srcPort = buf.getShort(offset) & 0xFFFF;
            result.dstPort = buf.getShort(offset + 2) & 0xFFFF;
            result.seqNumber = buf.getInt(offset + 4) & 0xFFFFFFFFL;
            result.ackNumber = buf.getInt(offset + 8) & 0xFFFFFFFFL;

            int dataOffset = (raw[offset + 12] >> 4) & 0x0F;
            int tcpHeaderLen = dataOffset * 4;
            result.tcpFlags = raw[offset + 13] & 0xFF;

            if (tcpHeaderLen < MIN_TCP_HEADER_LEN || length < offset + tcpHeaderLen) return false;
            result.hasTcp = true;
            offset += tcpHeaderLen;

        } else if (result.protocol == PROTO_UDP) {
            if (length < offset + UDP_HEADER_LEN) return false;

            result.srcPort = buf.getShort(offset) & 0xFFFF;
            result.dstPort = buf.getShort(offset + 2) & 0xFFFF;
            result.hasUdp = true;
            offset += UDP_HEADER_LEN;
        }

        // ── Payload ──
        if (offset < length) {
            result.payloadOffset = offset;
            result.payloadLength = length - offset;
        }

        return true;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /** Convert 6 bytes starting at {@code offset} to a MAC address string. */
    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format("%02x", data[offset + i] & 0xFF));
        }
        return sb.toString();
    }

    /** Convert raw 32-bit IP (network byte order) to dotted-decimal string. */
    public static String ipToString(int ip) {
        // IP bytes are in network order (big-endian) in the buffer
        return ((ip >> 24) & 0xFF) + "." +
                ((ip >> 16) & 0xFF) + "." +
                ((ip >> 8)  & 0xFF) + "." +
                (ip & 0xFF);
    }

    public static String protocolToString(int protocol) {
        return switch (protocol) {
            case PROTO_ICMP -> "ICMP";
            case PROTO_TCP  -> "TCP";
            case PROTO_UDP  -> "UDP";
            default         -> "Unknown(" + protocol + ")";
        };
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCP_SYN) != 0) sb.append("SYN ");
        if ((flags & TCP_ACK) != 0) sb.append("ACK ");
        if ((flags & TCP_FIN) != 0) sb.append("FIN ");
        if ((flags & TCP_RST) != 0) sb.append("RST ");
        if ((flags & TCP_PSH) != 0) sb.append("PSH ");
        if ((flags & TCP_URG) != 0) sb.append("URG ");
        return sb.isEmpty() ? "none" : sb.toString().trim();
    }

    private static void resetResult(ParsedPacket p) {
        p.hasIp = false;
        p.hasTcp = false;
        p.hasUdp = false;
        p.payloadOffset = 0;
        p.payloadLength = 0;
        p.tcpFlags = 0;
    }
}
