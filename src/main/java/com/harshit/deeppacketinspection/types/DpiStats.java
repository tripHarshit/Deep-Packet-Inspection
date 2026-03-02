package com.harshit.deeppacketinspection.types;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Global statistics for the DPI engine – uses atomics for thread-safe updates.
 */
public class DpiStats {

    private final AtomicLong totalPackets      = new AtomicLong();
    private final AtomicLong totalBytes        = new AtomicLong();
    private final AtomicLong forwardedPackets  = new AtomicLong();
    private final AtomicLong droppedPackets    = new AtomicLong();
    private final AtomicLong tcpPackets        = new AtomicLong();
    private final AtomicLong udpPackets        = new AtomicLong();
    private final AtomicLong otherPackets      = new AtomicLong();
    private final AtomicLong activeConnections = new AtomicLong();

    public AtomicLong totalPackets()      { return totalPackets; }
    public AtomicLong totalBytes()        { return totalBytes; }
    public AtomicLong forwardedPackets()  { return forwardedPackets; }
    public AtomicLong droppedPackets()    { return droppedPackets; }
    public AtomicLong tcpPackets()        { return tcpPackets; }
    public AtomicLong udpPackets()        { return udpPackets; }
    public AtomicLong otherPackets()      { return otherPackets; }
    public AtomicLong activeConnections() { return activeConnections; }
}
