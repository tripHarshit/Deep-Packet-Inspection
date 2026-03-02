package com.harshit.deeppacketinspection.io;

import com.harshit.deeppacketinspection.parser.PacketParser;
import com.harshit.deeppacketinspection.types.FiveTuple;
import com.harshit.deeppacketinspection.types.PacketJob;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.function.Consumer;

/**
 * Pure-Java PCAP file reader – reads the standard PCAP binary format directly
 * without needing any native library (no Npcap/WinPcap required).
 * <p>
 * Supports both little-endian (magic 0xA1B2C3D4) and big-endian (magic 0xD4C3B2A1)
 * PCAP files with microsecond or nanosecond timestamps.
 */
public class PcapFileReader {

    private static final Logger log = LoggerFactory.getLogger(PcapFileReader.class);

    private static final int PCAP_MAGIC_USEC  = 0xA1B2C3D4; // standard PCAP magic (microseconds)
    private static final int PCAP_MAGIC_NSEC  = 0xA1B23C4D; // nanosecond variant

    private static final int GLOBAL_HEADER_LEN = 24;
    private static final int PACKET_HEADER_LEN = 16;

    /**
     * Read all packets from a PCAP file and feed them to a consumer.
     *
     * @param filePath path to the .pcap file
     * @param consumer called for every successfully-parsed IP/TCP/UDP packet
     */
    public void readAll(String filePath, Consumer<PacketJob> consumer) {
        File file = new File(filePath);
        if (!file.exists() || !file.isFile()) {
            log.error("[PcapReader] File not found: {}", filePath);
            return;
        }

        try (DataInputStream dis = new DataInputStream(new BufferedInputStream(new FileInputStream(file)))) {
            // ── Read global header ──
            byte[] ghBytes = new byte[GLOBAL_HEADER_LEN];
            dis.readFully(ghBytes);

            int rawMagic = ByteBuffer.wrap(ghBytes, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
            ByteOrder order = detectByteOrder(rawMagic);
            if (order == null) {
                log.error("[PcapReader] Not a valid PCAP file (bad magic: 0x{}): {}",
                        Integer.toHexString(rawMagic), filePath);
                return;
            }

            ByteBuffer ghBuf = ByteBuffer.wrap(ghBytes).order(order);
            int magic      = ghBuf.getInt(0);
            int vMajor     = ghBuf.getShort(4) & 0xFFFF;
            int vMinor     = ghBuf.getShort(6) & 0xFFFF;
            int snapLen    = ghBuf.getInt(16);
            int linkType   = ghBuf.getInt(20);

            log.info("[PcapReader] Opened {} – PCAP v{}.{}, snap={}, linkType={}, order={}",
                    filePath, vMajor, vMinor, snapLen, linkType, order);

            if (linkType != 1) {
                log.warn("[PcapReader] Unsupported link type {} (only Ethernet/1 is supported)", linkType);
            }

            // ── Read packets ──
            byte[] phBytes = new byte[PACKET_HEADER_LEN];
            int packetId = 0;
            PacketParser.ParsedPacket parsed = new PacketParser.ParsedPacket();

            while (true) {
                // Try to read packet header
                int headerRead = readExactly(dis, phBytes, PACKET_HEADER_LEN);
                if (headerRead < PACKET_HEADER_LEN) break; // EOF

                ByteBuffer phBuf = ByteBuffer.wrap(phBytes).order(order);
                long tsSec   = phBuf.getInt(0)  & 0xFFFFFFFFL;
                long tsUsec  = phBuf.getInt(4)  & 0xFFFFFFFFL;
                int  inclLen = phBuf.getInt(8);
                int  origLen = phBuf.getInt(12);

                if (inclLen < 0 || inclLen > 262144) {  // sanity check (max 256KB)
                    log.warn("[PcapReader] Suspicious inclLen={} at packet {}; stopping", inclLen, packetId);
                    break;
                }

                byte[] rawData = new byte[inclLen];
                int dataRead = readExactly(dis, rawData, inclLen);
                if (dataRead < inclLen) {
                    log.warn("[PcapReader] Truncated packet {} (expected {} bytes, got {})", packetId, inclLen, dataRead);
                    break;
                }

                // Parse the packet
                parsed.timestampSec  = tsSec;
                parsed.timestampUsec = tsUsec;

                if (!PacketParser.parse(rawData, rawData.length, parsed)) {
                    packetId++;
                    continue;
                }

                // Only keep IP packets with TCP or UDP
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                    packetId++;
                    continue;
                }

                PacketJob job = buildJob(rawData, parsed, packetId);
                consumer.accept(job);
                packetId++;
            }

            log.info("[PcapReader] Finished reading {} packets from {}", packetId, filePath);

        } catch (EOFException e) {
            log.info("[PcapReader] Reached end of file: {}", filePath);
        } catch (Exception e) {
            log.error("[PcapReader] Error reading PCAP file: {}", filePath, e);
        }
    }

    /**
     * Detect byte order from the raw 4-byte magic number (read as big-endian).
     * <p>
     * PCAP magic = 0xA1B2C3D4.
     * - If file is big-endian:    bytes = A1 B2 C3 D4, read-as-BE = 0xA1B2C3D4  → BIG_ENDIAN
     * - If file is little-endian: bytes = D4 C3 B2 A1, read-as-BE = 0xD4C3B2A1  → LITTLE_ENDIAN
     */
    private ByteOrder detectByteOrder(int rawMagic) {
        // Raw magic was read as big-endian from the file bytes
        if (rawMagic == PCAP_MAGIC_USEC || rawMagic == PCAP_MAGIC_NSEC) {
            // File bytes match the magic directly in big-endian → file is big-endian
            return ByteOrder.BIG_ENDIAN;
        }
        int swapped = Integer.reverseBytes(rawMagic);
        if (swapped == PCAP_MAGIC_USEC || swapped == PCAP_MAGIC_NSEC) {
            // Swapped bytes match the magic → file is little-endian
            return ByteOrder.LITTLE_ENDIAN;
        }
        return null;
    }

    /**
     * Read exactly {@code len} bytes, returning the number actually read.
     */
    private int readExactly(DataInputStream dis, byte[] buf, int len) throws IOException {
        int totalRead = 0;
        while (totalRead < len) {
            int n = dis.read(buf, totalRead, len - totalRead);
            if (n < 0) return totalRead;
            totalRead += n;
        }
        return totalRead;
    }

    private PacketJob buildJob(byte[] rawData, PacketParser.ParsedPacket p, int packetId) {
        PacketJob job = new PacketJob();
        job.setPacketId(packetId);
        job.setTsSec(p.timestampSec);
        job.setTsUsec(p.timestampUsec);

        job.setTuple(new FiveTuple(p.srcIp, p.dstIp, p.srcPort, p.dstPort, p.protocol));
        job.setTcpFlags(p.tcpFlags);
        job.setData(rawData);

        // Offsets
        job.setEthOffset(0);
        job.setIpOffset(14); // Ethernet header = 14 bytes

        // IP header length
        int ipIhl = rawData[14] & 0x0F;
        int ipHeaderLen = ipIhl * 4;
        job.setTransportOffset(14 + ipHeaderLen);

        if (p.hasTcp && rawData.length > job.getTransportOffset() + 12) {
            int tcpDataOffset = (rawData[job.getTransportOffset() + 12] >> 4) & 0x0F;
            int tcpHeaderLen = tcpDataOffset * 4;
            job.setPayloadOffset(job.getTransportOffset() + tcpHeaderLen);
        } else if (p.hasUdp) {
            job.setPayloadOffset(job.getTransportOffset() + 8);
        }

        if (job.getPayloadOffset() > 0 && job.getPayloadOffset() < rawData.length) {
            job.setPayloadLength(rawData.length - job.getPayloadOffset());
        }

        return job;
    }
}
