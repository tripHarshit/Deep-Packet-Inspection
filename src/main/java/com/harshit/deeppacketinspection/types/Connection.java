package com.harshit.deeppacketinspection.types;

import java.time.Instant;

/**
 * Mutable connection entry tracked per flow – mirrors the C++ Connection struct.
 * Each FastPath thread has its own set of Connection objects, so no synchronization is needed.
 */
public class Connection {

    private final FiveTuple tuple;
    private ConnectionState state = ConnectionState.NEW;
    private AppType appType = AppType.UNKNOWN;
    private String sni = "";

    private long packetsIn;
    private long packetsOut;
    private long bytesIn;
    private long bytesOut;

    private final Instant firstSeen;
    private Instant lastSeen;

    private PacketAction action = PacketAction.FORWARD;

    // TCP state tracking
    private boolean synSeen;
    private boolean synAckSeen;
    private boolean finSeen;

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
        this.firstSeen = Instant.now();
        this.lastSeen = this.firstSeen;
    }

    // ---- Getters / Setters ----

    public FiveTuple getTuple()         { return tuple; }
    public ConnectionState getState()   { return state; }
    public void setState(ConnectionState s) { this.state = s; }

    public AppType getAppType()         { return appType; }
    public void setAppType(AppType a)   { this.appType = a; }

    public String getSni()              { return sni; }
    public void setSni(String s)        { this.sni = s; }

    public long getPacketsIn()          { return packetsIn; }
    public long getPacketsOut()         { return packetsOut; }
    public long getBytesIn()            { return bytesIn; }
    public long getBytesOut()           { return bytesOut; }

    public Instant getFirstSeen()       { return firstSeen; }
    public Instant getLastSeen()        { return lastSeen; }

    public PacketAction getAction()     { return action; }
    public void setAction(PacketAction a) { this.action = a; }

    public boolean isSynSeen()          { return synSeen; }
    public void setSynSeen(boolean v)   { this.synSeen = v; }

    public boolean isSynAckSeen()       { return synAckSeen; }
    public void setSynAckSeen(boolean v){ this.synAckSeen = v; }

    public boolean isFinSeen()          { return finSeen; }
    public void setFinSeen(boolean v)   { this.finSeen = v; }

    /** Update stats for an incoming packet. */
    public void update(long packetSize, boolean outbound) {
        lastSeen = Instant.now();
        if (outbound) {
            packetsOut++;
            bytesOut += packetSize;
        } else {
            packetsIn++;
            bytesIn += packetSize;
        }
    }
}
