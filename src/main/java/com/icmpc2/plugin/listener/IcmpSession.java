package com.icmpc2.plugin.listener;

import com.icmpc2.plugin.crypto.XChaCha20Poly1305;
import com.icmpc2.plugin.protocol.IcmpCovertPacket;
import com.icmpc2.plugin.protocol.PacketCodec;
import com.shelldot.tuoni.plugin.sdk.listener.Agent;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;

public class IcmpSession {

    public enum State {
        INIT, ESTABLISHED, ACTIVE
    }

    private final String sessionKey;
    private final String srcIp;
    private final byte[] sharedSecret;
    private final byte[] tsMask;
    private volatile State state = State.INIT;
    private volatile Agent agent;
    private volatile String agentGuid;
    private int txSeqNum = 0;
    private int lastRxSeqNum = -1;
    private volatile long lastSeenEpochSeconds = System.currentTimeMillis() / 1000;
    private volatile long lastCallbackNotifyMs = 0;

    public long getLastCallbackNotifyMs() { return lastCallbackNotifyMs; }
    public void setLastCallbackNotifyMs(long ms) { this.lastCallbackNotifyMs = ms; }

    private volatile int[] pendingBeaconUpdate = null;

    public void setPendingBeaconUpdate(int minMs, int maxMs) {
        this.pendingBeaconUpdate = new int[]{minMs, maxMs};
    }

    public int[] pollPendingBeaconUpdate() {
        int[] update = this.pendingBeaconUpdate;
        this.pendingBeaconUpdate = null;
        return update;
    }

    /* Tuoni AES key — used for three purposes:
     * 1. GCM agents: convert CBC-encrypted commands to GCM before delivery.
     * 2. Mac/custom agents: listener-generated key for wrapping plaintext results into CBC.
     * 3. All agents: server-side decryption for sleep/cd command detection.
     * For COM agents, commands and results pass through encrypted as-is (see agentOwnsKey). */
    private volatile boolean gcmAgent = false;
    private volatile byte[] tuoniAesKey;

    /* True when the AES key came from the agent's own metadata (COM/DEF agent).
     * False when the listener generated a synthetic key (Mac/custom agent).
     * COM agents decrypt commands themselves, so we must pass encrypted 0x93 data through.
     * Mac agents have no encryption, so we decrypt and deliver plaintext. */
    private volatile boolean agentOwnsKey = false;

    public boolean isGcmAgent() { return gcmAgent; }
    public void setGcmAgent(boolean gcm) { this.gcmAgent = gcm; }
    public byte[] getTuoniAesKey() { return tuoniAesKey; }
    public void setTuoniAesKey(byte[] key) { this.tuoniAesKey = key != null ? key.clone() : null; }
    public boolean isAgentOwnsKey() { return agentOwnsKey; }
    public void setAgentOwnsKey(boolean owns) { this.agentOwnsKey = owns; }

    public void touchLastSeen() {
        this.lastSeenEpochSeconds = System.currentTimeMillis() / 1000;
    }

    public long getLastSeenEpochSeconds() {
        return lastSeenEpochSeconds;
    }

    private final Queue<byte[]> pendingCommands = new ConcurrentLinkedQueue<>();

    /* Outbound fragmentation for commands > MAX_PAYLOAD_PER_PACKET */
    private static final int MAX_PAYLOAD_PER_PACKET = 1344; // 1400 - 48 overhead - 8 inner header
    private final Queue<byte[]> outboundFragments = new ConcurrentLinkedQueue<>();

    /* Fragment reassembly (inbound) */
    private ByteArrayOutputStream reassemblyBuffer = null;
    private int reassemblyMsgType = -1;

    public IcmpSession(String sessionKey, String srcIp, byte[] sharedSecret, byte[] tsMask) {
        this.sessionKey = sessionKey;
        this.srcIp = srcIp;
        this.sharedSecret = sharedSecret.clone();
        this.tsMask = tsMask.clone();
    }

    public String getSessionKey() { return sessionKey; }
    public String getSrcIp() { return srcIp; }
    public State getState() { return state; }
    public void setState(State state) { this.state = state; }
    public Agent getAgent() { return agent; }
    public void setAgent(Agent agent) { this.agent = agent; }
    public String getAgentGuid() { return agentGuid; }
    public void setAgentGuid(String guid) { this.agentGuid = guid; }
    public byte[] getSharedSecret() { return sharedSecret; }
    public byte[] getTsMask() { return tsMask; }

    public void enqueuePendingCommand(byte[] command) {
        pendingCommands.offer(command);
    }

    public byte[] dequeuePendingCommand() {
        return pendingCommands.poll();
    }

    /**
     * Check if there are pending outbound fragments to send.
     */
    public boolean hasOutboundFragments() {
        return !outboundFragments.isEmpty();
    }

    /**
     * Get the next outbound fragment to send. Returns null if none pending.
     */
    public byte[] pollOutboundFragment() {
        return outboundFragments.poll();
    }

    /**
     * Fragment a large command and queue the fragments for outbound delivery.
     * Each fragment is stored with its appropriate flag prefix byte so the
     * caller can use it to set packet flags.
     *
     * Returns the FIRST fragment (caller should send it immediately).
     * Remaining fragments are queued and retrieved via pollOutboundFragment().
     */
    public OutboundFragment fragmentCommand(byte[] command) {
        if (command.length <= MAX_PAYLOAD_PER_PACKET) {
            return new OutboundFragment(FLAG_SINGLE, command);
        }

        /* Split into chunks */
        int offset = 0;
        boolean first = true;
        OutboundFragment firstFrag = null;

        while (offset < command.length) {
            int remaining = command.length - offset;
            int chunkSize = Math.min(remaining, MAX_PAYLOAD_PER_PACKET);
            byte[] chunk = new byte[chunkSize];
            System.arraycopy(command, offset, chunk, 0, chunkSize);

            int flags;
            if (first) {
                flags = FLAG_FIRST_FRAG;
                first = false;
            } else if (offset + chunkSize >= command.length) {
                flags = FLAG_LAST_FRAG;
            } else {
                flags = FLAG_MORE_FRAGS;
            }

            OutboundFragment frag = new OutboundFragment(flags, chunk);
            if (firstFrag == null) {
                firstFrag = frag;
            } else {
                outboundFragments.offer(serializeFragment(frag));
            }

            offset += chunkSize;
        }

        return firstFrag;
    }

    private byte[] serializeFragment(OutboundFragment frag) {
        /* Store as: [1 byte flags][payload] */
        byte[] stored = new byte[1 + frag.payload().length];
        stored[0] = (byte) frag.flags();
        System.arraycopy(frag.payload(), 0, stored, 1, frag.payload().length);
        return stored;
    }

    public OutboundFragment deserializeFragment(byte[] stored) {
        int flags = stored[0] & 0xFF;
        byte[] payload = new byte[stored.length - 1];
        System.arraycopy(stored, 1, payload, 0, payload.length);
        return new OutboundFragment(flags, payload);
    }

    public record OutboundFragment(int flags, byte[] payload) {}

    /**
     * Validate sequence number (replay detection).
     * Rejects packets with seq <= last seen.
     */
    public boolean validateSeqNum(int seqNum) {
        if (seqNum <= lastRxSeqNum) return false;
        lastRxSeqNum = seqNum;
        return true;
    }

    /**
     * Try to decrypt raw packet data using this session's key.
     * Returns decoded packet or null if MAC check fails.
     */
    public IcmpCovertPacket tryDecrypt(byte[] rawData) {
        return PacketCodec.tryDecode(sharedSecret, tsMask, rawData);
    }

    /* ── Fragment reassembly ─────────────────────────────────────�� */

    /** Fragment flag constants (must match agent protocol.h) */
    public static final int FLAG_FIRST_FRAG = 0x01;
    public static final int FLAG_LAST_FRAG  = 0x02;
    public static final int FLAG_SINGLE     = 0x03;
    public static final int FLAG_MORE_FRAGS = 0x04;

    /**
     * Handle a fragment. Returns null if reassembly is still in progress,
     * or the fully reassembled payload bytes when complete.
     */
    public byte[] handleFragment(int flags, int msgType, byte[] payload) {
        if (flags == FLAG_SINGLE) {
            /* Non-fragmented - return immediately */
            reassemblyBuffer = null;
            return payload;
        }

        if ((flags & FLAG_FIRST_FRAG) != 0) {
            /* Start new reassembly */
            reassemblyBuffer = new ByteArrayOutputStream();
            reassemblyMsgType = msgType;
        }

        if (reassemblyBuffer == null) {
            /* Got a continuation without a first fragment - discard */
            return null;
        }

        if (payload != null && payload.length > 0) {
            reassemblyBuffer.write(payload, 0, payload.length);
        }

        if ((flags & FLAG_LAST_FRAG) != 0) {
            /* Reassembly complete */
            byte[] complete = reassemblyBuffer.toByteArray();
            reassemblyBuffer = null;
            return complete;
        }

        /* More fragments expected */
        return null;
    }

    public int getReassemblyMsgType() {
        return reassemblyMsgType;
    }

    /**
     * Encode a packet for sending to this session's agent, matching the
     * incoming request's data size so the reply looks like a normal echo.
     *
     * @param requestDataLen  The ICMP data length of the incoming echo request.
     *                        Reply will be padded to this size. Pass 0 for default.
     * @param osDefaultSize   The agent's OS-native default ping size (56 or 32).
     */
    public byte[] encodePacket(int msgType, int flags, short fragId, byte[] payload,
                               int requestDataLen, int osDefaultSize) {
        byte[] encoded = PacketCodec.encode(sharedSecret, tsMask, txSeqNum,
                                            msgType, flags, fragId, payload,
                                            requestDataLen, osDefaultSize);
        txSeqNum++;
        return encoded;
    }

    /**
     * Legacy encode without request-size matching.
     */
    public byte[] encodePacket(int msgType, int flags, short fragId, byte[] payload) {
        return encodePacket(msgType, flags, fragId, payload, 0, PacketCodec.DEFAULT_LINUX_SIZE);
    }
}
