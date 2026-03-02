package com.harshit.deeppacketinspection.types;

/**
 * What action to take with a packet after inspection.
 */
public enum PacketAction {
    FORWARD,
    DROP,
    INSPECT,
    LOG_ONLY
}
