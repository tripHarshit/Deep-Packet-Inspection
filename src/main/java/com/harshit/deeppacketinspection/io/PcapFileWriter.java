package com.harshit.deeppacketinspection.io;

import com.harshit.deeppacketinspection.types.PacketJob;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Writes forwarded packets to an output PCAP file.
 * Thread-safe – uses synchronized methods for concurrent FP output.
 */
public class PcapFileWriter implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(PcapFileWriter.class);
    private final OutputStream out;

    public PcapFileWriter(String filePath) throws IOException {
        this.out = new BufferedOutputStream(new FileOutputStream(filePath));
        writeGlobalHeader();
    }

    /** Write the standard PCAP global header (little-endian). */
    private void writeGlobalHeader() throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(0xA1B2C3D4); // magic number
        buf.putShort((short) 2); // version major
        buf.putShort((short) 4); // version minor
        buf.putInt(0);           // thiszone
        buf.putInt(0);           // sigfigs
        buf.putInt(65535);       // snaplen
        buf.putInt(1);           // network = Ethernet
        out.write(buf.array());
    }

    /** Write a single packet (PCAP packet header + raw data). */
    public synchronized void writePacket(PacketJob job) {
        try {
            byte[] data = job.getData();
            ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            buf.putInt((int) job.getTsSec());
            buf.putInt((int) job.getTsUsec());
            buf.putInt(data.length); // incl_len
            buf.putInt(data.length); // orig_len
            out.write(buf.array());
            out.write(data);
        } catch (IOException e) {
            log.error("[PcapWriter] Error writing packet", e);
        }
    }

    @Override
    public void close() throws IOException {
        out.flush();
        out.close();
    }
}
