package com.harshit.deeppacketinspection.types;

/**
 * Wrapper that carries a parsed packet through the LB → FP pipeline.
 * Mirrors the C++ PacketJob struct.
 */
public class PacketJob {

    private int packetId;
    private FiveTuple tuple;
    private byte[] data;           // Full raw packet bytes

    private int ethOffset;
    private int ipOffset;
    private int transportOffset;
    private int payloadOffset;
    private int payloadLength;
    private int tcpFlags;

    // Timestamps (from PCAP header)
    private long tsSec;
    private long tsUsec;

    // ---- Getters / Setters ----

    public int getPacketId()              { return packetId; }
    public void setPacketId(int v)        { this.packetId = v; }

    public FiveTuple getTuple()           { return tuple; }
    public void setTuple(FiveTuple v)     { this.tuple = v; }

    public byte[] getData()               { return data; }
    public void setData(byte[] v)         { this.data = v; }

    public int getEthOffset()             { return ethOffset; }
    public void setEthOffset(int v)       { this.ethOffset = v; }

    public int getIpOffset()              { return ipOffset; }
    public void setIpOffset(int v)        { this.ipOffset = v; }

    public int getTransportOffset()       { return transportOffset; }
    public void setTransportOffset(int v) { this.transportOffset = v; }

    public int getPayloadOffset()         { return payloadOffset; }
    public void setPayloadOffset(int v)   { this.payloadOffset = v; }

    public int getPayloadLength()         { return payloadLength; }
    public void setPayloadLength(int v)   { this.payloadLength = v; }

    public int getTcpFlags()              { return tcpFlags; }
    public void setTcpFlags(int v)        { this.tcpFlags = v; }

    public long getTsSec()                { return tsSec; }
    public void setTsSec(long v)          { this.tsSec = v; }

    public long getTsUsec()               { return tsUsec; }
    public void setTsUsec(long v)         { this.tsUsec = v; }
}
