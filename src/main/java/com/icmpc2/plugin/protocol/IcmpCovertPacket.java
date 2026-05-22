package com.icmpc2.plugin.protocol;

public record IcmpCovertPacket(
    byte[] maskedTimestamp,
    int seqNum,
    int msgType,
    int flags,
    short fragId,
    int payloadLength,
    byte[] payload
) {
    public static final int MSG_HEARTBEAT = 0x00;
    public static final int MSG_INIT_REQ  = 0x01;
    public static final int MSG_INIT_RSP  = 0x02;
    public static final int MSG_POLL      = 0x03;
    public static final int MSG_DATA      = 0x04;
    public static final int MSG_ACK       = 0x05;
    public static final int MSG_CHECKIN   = 0x06;
    public static final int MSG_TASKING   = 0x07;
    public static final int MSG_RESULT         = 0x08;
    public static final int MSG_CONFIG_UPDATE  = 0x09;

    public static final int FLAG_FIRST_FRAG = 0x01;
    public static final int FLAG_LAST_FRAG  = 0x02;
    public static final int FLAG_SINGLE     = 0x03;
    public static final int FLAG_MORE_FRAGS = 0x04;

    public static final int OUTER_HEADER_SIZE = 8;  /* masked timestamp only */
    public static final int NONCE_SIZE = 24;
    public static final int MAC_SIZE = 16;
    public static final int INNER_HEADER_SIZE = 8;  /* seq(4) + type(1) + flags(1) + fragid(2) */
    public static final int OVERHEAD = OUTER_HEADER_SIZE + NONCE_SIZE + MAC_SIZE;
}
