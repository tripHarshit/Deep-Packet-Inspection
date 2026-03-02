package com.harshit.deeppacketinspection.types;

/**
 * Tracks the lifecycle state of a connection/flow.
 */
public enum ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
}
