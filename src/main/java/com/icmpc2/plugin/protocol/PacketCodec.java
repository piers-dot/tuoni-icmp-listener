package com.icmpc2.plugin.protocol;

import com.icmpc2.plugin.crypto.XChaCha20Poly1305;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.time.Instant;

public final class PacketCodec {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** OS-native default ping data sizes (used when no request size is available) */
    public static final int DEFAULT_LINUX_SIZE   = 56;  // ping -s 56 (default)
    public static final int DEFAULT_MACOS_SIZE   = 56;  // ping -s 56 (default)
    public static final int DEFAULT_WINDOWS_SIZE = 32;  // ping default
    public static final int DEFAULT_BSD_SIZE     = 56;  // ping -s 56 (default)

    private PacketCodec() {}

    /**
     * Try to decode an incoming packet using the given key and timestamp mask.
     * Returns null if decryption fails (MAC mismatch = not our packet).
     *
     * The wire format has random padding after the AEAD blob (ciphertext+MAC).
     * Since we don't know the padding length, we try decryption with decreasing
     * assumed ciphertext+tag sizes until the MAC passes (max ~32 attempts).
     */
    public static IcmpCovertPacket tryDecode(byte[] key, byte[] tsMask, byte[] data) {
        if (data == null || data.length < IcmpCovertPacket.OVERHEAD + IcmpCovertPacket.INNER_HEADER_SIZE)
            return null;

        byte[] maskedTs = new byte[8];
        System.arraycopy(data, 0, maskedTs, 0, 8);

        byte[] nonce = new byte[IcmpCovertPacket.NONCE_SIZE];
        System.arraycopy(data, 8, nonce, 0, IcmpCovertPacket.NONCE_SIZE);

        int blobStart = 8 + IcmpCovertPacket.NONCE_SIZE;
        int blobLen = data.length - blobStart;
        int minCtTag = IcmpCovertPacket.INNER_HEADER_SIZE + IcmpCovertPacket.MAC_SIZE;
        if (blobLen < minCtTag)
            return null;

        /* Try decryption with decreasing assumed sizes to handle trailing padding.
         * Padding can be up to ~200 bytes (reply matched to request size).
         * Cap at 256 attempts which covers all realistic cases. */
        byte[] plaintext = null;
        int maxPaddingToStrip = Math.min(blobLen - minCtTag, 256);
        for (int strip = 0; strip <= maxPaddingToStrip; strip++) {
            int tryLen = blobLen - strip;
            byte[] cipherAndTag = new byte[tryLen];
            System.arraycopy(data, blobStart, cipherAndTag, 0, tryLen);
            plaintext = XChaCha20Poly1305.decrypt(key, nonce, cipherAndTag, maskedTs);
            if (plaintext != null)
                break;
        }

        if (plaintext == null)
            return null;

        if (plaintext.length < IcmpCovertPacket.INNER_HEADER_SIZE)
            return null;

        ByteBuffer inner = ByteBuffer.wrap(plaintext).order(ByteOrder.LITTLE_ENDIAN);
        int seqNum = inner.getInt();
        int msgType = inner.get() & 0xFF;
        int flags = inner.get() & 0xFF;
        short fragId = inner.getShort();

        int payloadLen = plaintext.length - IcmpCovertPacket.INNER_HEADER_SIZE;
        byte[] payload = null;
        if (payloadLen > 0) {
            payload = new byte[payloadLen];
            System.arraycopy(plaintext, IcmpCovertPacket.INNER_HEADER_SIZE, payload, 0, payloadLen);
        }

        return new IcmpCovertPacket(maskedTs, seqNum, msgType, flags, fragId, payloadLen, payload);
    }

    /**
     * Encode a packet with AEAD encryption, padding the reply to match the
     * incoming request's size. In real ICMP, echo reply data == echo request
     * data (same size). Mismatched sizes are a strong IDS indicator of tunneling.
     *
     * @param requestDataLen  The data length of the incoming ICMP echo request.
     *                        The reply will be padded to match. Pass 0 to use
     *                        a default size based on the agent's OS.
     * @param osDefaultSize   The OS-native default ping size for this agent
     *                        (e.g., 56 for Linux, 32 for Windows). Used as a
     *                        floor if requestDataLen is too small to hold C2 data.
     */
    public static byte[] encode(byte[] key, byte[] tsMask, int seqNum,
                                int msgType, int flags, short fragId, byte[] payload,
                                int requestDataLen, int osDefaultSize) {
        /* Build masked timestamp */
        byte[] maskedTs = buildMaskedTimestamp(tsMask);

        /* Build inner plaintext */
        int payloadLen = (payload != null) ? payload.length : 0;
        int innerLen = IcmpCovertPacket.INNER_HEADER_SIZE + payloadLen;
        byte[] inner = new byte[innerLen];
        ByteBuffer ib = ByteBuffer.wrap(inner).order(ByteOrder.LITTLE_ENDIAN);
        ib.putInt(seqNum);
        ib.put((byte) msgType);
        ib.put((byte) flags);
        ib.putShort(fragId);
        if (payload != null)
            ib.put(payload);

        /* Generate random nonce */
        byte[] nonce = XChaCha20Poly1305.generateNonce();

        /* AEAD encrypt with masked timestamp as AD */
        byte[] cipherAndTag = XChaCha20Poly1305.encrypt(key, nonce, inner, maskedTs);

        /* ── Reply size selection ──────────────────────────────────
         *
         * Priority:
         * 1. Match the incoming request's data size (most natural).
         *    A real echo reply always mirrors the request size.
         * 2. If the C2 ciphertext doesn't fit the request size,
         *    use the minimum size that fits.
         * 3. Fall back to the OS default if no request size given.
         */
        int coreLen = 8 + IcmpCovertPacket.NONCE_SIZE + cipherAndTag.length;
        int totalLen;

        if (requestDataLen > 0 && requestDataLen >= coreLen) {
            /* Best case: reply matches request size exactly */
            totalLen = requestDataLen;
        } else if (requestDataLen > 0) {
            /* Request was too small for our C2 data — use the minimum that fits.
             * This can happen when agent sends a small poll but server has a
             * tasking payload. Acceptable: looks like a custom ping -s. */
            totalLen = coreLen;
        } else {
            /* No request size (e.g., init response, first packet).
             * Use the agent's OS default + small jitter. */
            totalLen = Math.max(coreLen, osDefaultSize);
            totalLen += RANDOM.nextInt(osDefaultSize > 32 ? 8 : 4);
        }

        if (totalLen > 1400) totalLen = 1400;

        byte[] result = new byte[totalLen];
        ByteBuffer out = ByteBuffer.wrap(result);
        out.put(maskedTs);
        out.put(nonce);
        out.put(cipherAndTag);

        /* Fill remaining with random padding */
        if (out.remaining() > 0) {
            byte[] pad = new byte[out.remaining()];
            RANDOM.nextBytes(pad);
            out.put(pad);
        }

        return result;
    }

    /**
     * Legacy encode without request-size matching (used for init responses
     * where we don't have a session yet).
     */
    public static byte[] encode(byte[] key, byte[] tsMask, int seqNum,
                                int msgType, int flags, short fragId, byte[] payload) {
        return encode(key, tsMask, seqNum, msgType, flags, fragId, payload, 0, DEFAULT_LINUX_SIZE);
    }

    private static byte[] buildMaskedTimestamp(byte[] tsMask) {
        Instant now = Instant.now();
        int sec = (int) now.getEpochSecond();
        int usec = now.getNano() / 1000;

        byte[] ts = new byte[8];
        ByteBuffer buf = ByteBuffer.wrap(ts).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(sec);
        buf.putInt(usec);

        for (int i = 0; i < 8; i++)
            ts[i] ^= tsMask[i];

        return ts;
    }
}
