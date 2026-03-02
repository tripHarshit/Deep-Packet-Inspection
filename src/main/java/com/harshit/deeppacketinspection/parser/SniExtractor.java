package com.harshit.deeppacketinspection.parser;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the Server Name Indication (SNI) from a TLS Client Hello,
 * HTTP Host header, and DNS query domain.
 * <p>
 * Mirrors the C++ SNIExtractor / HTTPHostExtractor / DNSExtractor classes.
 * All parsing is done manually with byte-level access – no external library.
 */
public class SniExtractor {

    // TLS constants
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI          = 0x0000;
    private static final int SNI_TYPE_HOSTNAME      = 0x00;

    // ════════════════════════════════════════════════════════════════════════
    // TLS SNI
    // ════════════════════════════════════════════════════════════════════════

    /** Returns true if the payload looks like a TLS Client Hello. */
    public static boolean isTlsClientHello(byte[] payload, int offset, int length) {
        if (length < 9) return false;
        if ((payload[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) return false;

        int version = readUint16BE(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304) return false;

        int recordLen = readUint16BE(payload, offset + 3);
        if (recordLen > length - 5) return false;

        if ((payload[offset + 5] & 0xFF) != HANDSHAKE_CLIENT_HELLO) return false;

        return true;
    }

    /**
     * Extract the SNI hostname from a TLS Client Hello payload.
     *
     * @param payload raw bytes
     * @param off     start offset of the TLS record inside {@code payload}
     * @param len     number of usable bytes starting at {@code off}
     * @return the hostname, or empty if not found
     */
    public static Optional<String> extractSni(byte[] payload, int off, int len) {
        if (!isTlsClientHello(payload, off, len)) return Optional.empty();

        int pos = off + 5; // skip TLS record header (5 bytes)

        // Handshake header: type(1) + length(3)
        // we already verified type == 0x01
        /* int handshakeLen = readUint24BE(payload, pos + 1); */
        pos += 4;

        // Client version (2 bytes)
        pos += 2;
        // Random (32 bytes)
        pos += 32;

        // Session ID
        if (pos >= off + len) return Optional.empty();
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites
        if (pos + 2 > off + len) return Optional.empty();
        int cipherLen = readUint16BE(payload, pos);
        pos += 2 + cipherLen;

        // Compression methods
        if (pos >= off + len) return Optional.empty();
        int compLen = payload[pos] & 0xFF;
        pos += 1 + compLen;

        // Extensions length
        if (pos + 2 > off + len) return Optional.empty();
        int extensionsLen = readUint16BE(payload, pos);
        pos += 2;

        int extensionsEnd = pos + extensionsLen;
        if (extensionsEnd > off + len) extensionsEnd = off + len; // truncated

        // Walk extensions
        while (pos + 4 <= extensionsEnd) {
            int extType = readUint16BE(payload, pos);
            int extLen  = readUint16BE(payload, pos + 2);
            pos += 4;

            if (pos + extLen > extensionsEnd) break;

            if (extType == EXTENSION_SNI) {
                if (extLen < 5) break;
                /* int sniListLen = readUint16BE(payload, pos); */
                int sniType = payload[pos + 2] & 0xFF;
                int sniLen  = readUint16BE(payload, pos + 3);

                if (sniType != SNI_TYPE_HOSTNAME) break;
                if (sniLen > extLen - 5) break;

                return Optional.of(new String(payload, pos + 5, sniLen, StandardCharsets.US_ASCII));
            }

            pos += extLen;
        }

        return Optional.empty();
    }

    // ════════════════════════════════════════════════════════════════════════
    // HTTP Host header
    // ════════════════════════════════════════════════════════════════════════

    /** Returns true if the payload starts with a common HTTP method. */
    public static boolean isHttpRequest(byte[] payload, int off, int len) {
        if (len < 4) return false;
        String start = new String(payload, off, Math.min(len, 7), StandardCharsets.US_ASCII);
        return start.startsWith("GET ") || start.startsWith("POST") ||
                start.startsWith("PUT ") || start.startsWith("HEAD") ||
                start.startsWith("DELE") || start.startsWith("PATC") ||
                start.startsWith("OPTI");
    }

    /**
     * Extract the Host header from an HTTP request.
     */
    public static Optional<String> extractHttpHost(byte[] payload, int off, int len) {
        if (!isHttpRequest(payload, off, len)) return Optional.empty();

        int end = off + len;
        for (int i = off; i + 6 < end; i++) {
            if ((payload[i] == 'H' || payload[i] == 'h') &&
                    (payload[i + 1] == 'o' || payload[i + 1] == 'O') &&
                    (payload[i + 2] == 's' || payload[i + 2] == 'S') &&
                    (payload[i + 3] == 't' || payload[i + 3] == 'T') &&
                    payload[i + 4] == ':') {

                int start = i + 5;
                while (start < end && (payload[start] == ' ' || payload[start] == '\t')) start++;

                int lineEnd = start;
                while (lineEnd < end && payload[lineEnd] != '\r' && payload[lineEnd] != '\n') lineEnd++;

                if (lineEnd > start) {
                    String host = new String(payload, start, lineEnd - start, StandardCharsets.US_ASCII);
                    int colon = host.indexOf(':');
                    if (colon >= 0) host = host.substring(0, colon);
                    return Optional.of(host);
                }
            }
        }
        return Optional.empty();
    }

    // ════════════════════════════════════════════════════════════════════════
    // DNS query
    // ════════════════════════════════════════════════════════════════════════

    /** Check if payload is a DNS query (not response). */
    public static boolean isDnsQuery(byte[] payload, int off, int len) {
        if (len < 12) return false;
        int flags = payload[off + 2] & 0xFF;
        if ((flags & 0x80) != 0) return false; // response
        int qdcount = readUint16BE(payload, off + 4);
        return qdcount > 0;
    }

    /** Extract the queried domain name from a DNS query. */
    public static Optional<String> extractDnsQuery(byte[] payload, int off, int len) {
        if (!isDnsQuery(payload, off, len)) return Optional.empty();

        int pos = off + 12;
        int end = off + len;
        StringBuilder domain = new StringBuilder();

        while (pos < end) {
            int labelLen = payload[pos] & 0xFF;
            if (labelLen == 0) break;
            if (labelLen > 63) break; // pointer / invalid

            pos++;
            if (pos + labelLen > end) break;

            if (!domain.isEmpty()) domain.append('.');
            domain.append(new String(payload, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;
        }

        return domain.isEmpty() ? Optional.empty() : Optional.of(domain.toString());
    }

    // ════════════════════════════════════════════════════════════════════════
    // QUIC (simplified)
    // ════════════════════════════════════════════════════════════════════════

    /** Check if payload looks like a QUIC Initial packet. */
    public static boolean isQuicInitial(byte[] payload, int off, int len) {
        if (len < 5) return false;
        return (payload[off] & 0x80) != 0; // long header form bit set
    }

    /**
     * Attempt to find a TLS Client Hello embedded inside a QUIC Initial packet
     * by scanning for the handshake type byte.
     */
    public static Optional<String> extractQuicSni(byte[] payload, int off, int len) {
        if (!isQuicInitial(payload, off, len)) return Optional.empty();

        int end = off + len;
        for (int i = off; i + 50 < end; i++) {
            if ((payload[i] & 0xFF) == HANDSHAKE_CLIENT_HELLO) {
                int remaining = end - i + 5;
                if (i >= 5) { // need 5 bytes before for TLS record header
                    var result = extractSni(payload, i - 5, remaining);
                    if (result.isPresent()) return result;
                }
            }
        }
        return Optional.empty();
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    static int readUint24BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 16) |
                ((data[offset + 1] & 0xFF) << 8) |
                (data[offset + 2] & 0xFF);
    }
}
