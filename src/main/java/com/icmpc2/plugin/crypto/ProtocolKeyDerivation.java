package com.icmpc2.plugin.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;

/**
 * Key derivation functions for the hardened ICMP protocol.
 * Uses Blake2b with domain separation, matching Monocypher's crypto_blake2b
 * on the C agent side. Domain strings and input ordering are identical,
 * producing byte-for-byte identical derived keys on both sides.
 */
public final class ProtocolKeyDerivation {

    private ProtocolKeyDerivation() {}

    public static int getEpochDay() {
        return (int) (Instant.now().getEpochSecond() / 86400);
    }

    public static byte[] deriveTimestampMask(byte[] seed) {
        byte[] hash = blake2b32("icmp-ts-v1", seed);
        byte[] mask = new byte[8];
        System.arraycopy(hash, 0, mask, 0, 8);
        return mask;
    }

    public static byte[] deriveDailyKey(byte[] seed, int epochDay) {
        byte[] dayBytes = new byte[4];
        ByteBuffer.wrap(dayBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(epochDay);

        byte[] input = concat(seed, dayBytes);
        return blake2b32("icmp-epoch-v1", input);
    }

    public static byte[] deriveInitKey(byte[] serverPubkey, byte[] seed, int epochDay) {
        byte[] dailyKey = deriveDailyKey(seed, epochDay);
        byte[] input = concat(concat(serverPubkey, seed), dailyKey);
        return blake2b32("icmp-init-v1", input);
    }

    /**
     * Minimal Blake2b-256 implementation for cross-compatibility with Monocypher.
     * Domain string is mixed via blake2b_update before the data.
     */
    private static byte[] blake2b32(String domain, byte[] data) {
        return Blake2b.hash(32, domain.getBytes(), data);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    /**
     * Minimal Blake2b implementation matching Monocypher's crypto_blake2b.
     * Only supports keyed=false, outputLen up to 64.
     */
    static final class Blake2b {

        private static final long[] IV = {
            0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL,
            0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
            0x510e527fade682d1L, 0x9b05688c2b3e6c1fL,
            0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L
        };

        private static final int[][] SIGMA = {
            {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
            {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
            {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
            {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
            {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
            {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
            {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
            {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
            {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
            {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
            {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
            {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}
        };

        static byte[] hash(int outLen, byte[] domain, byte[] data) {
            long[] h = IV.clone();
            h[0] ^= 0x01010000L | (outLen & 0xff);

            byte[] input = new byte[domain.length + data.length];
            System.arraycopy(domain, 0, input, 0, domain.length);
            System.arraycopy(data, 0, input, domain.length, data.length);

            int offset = 0;
            long bytesCompressed = 0;

            while (offset + 128 <= input.length) {
                bytesCompressed += 128;
                long[] m = bytesToWords(input, offset);
                compress(h, m, bytesCompressed, false);
                offset += 128;
            }

            byte[] lastBlock = new byte[128];
            int remaining = input.length - offset;
            if (remaining > 0)
                System.arraycopy(input, offset, lastBlock, 0, remaining);
            bytesCompressed += remaining;
            long[] m = bytesToWords(lastBlock, 0);
            compress(h, m, bytesCompressed, true);

            byte[] out = new byte[outLen];
            ByteBuffer bb = ByteBuffer.wrap(new byte[64]).order(ByteOrder.LITTLE_ENDIAN);
            for (long w : h) bb.putLong(w);
            System.arraycopy(bb.array(), 0, out, 0, outLen);
            return out;
        }

        private static long[] bytesToWords(byte[] data, int offset) {
            long[] words = new long[16];
            ByteBuffer bb = ByteBuffer.wrap(data, offset, 128).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i < 16; i++) words[i] = bb.getLong();
            return words;
        }

        private static void compress(long[] h, long[] m, long t, boolean last) {
            long[] v = new long[16];
            System.arraycopy(h, 0, v, 0, 8);
            System.arraycopy(IV, 0, v, 8, 8);
            v[12] ^= t;
            if (last) v[14] ^= 0xFFFFFFFFFFFFFFFFL;

            for (int round = 0; round < 12; round++) {
                int[] s = SIGMA[round];
                g(v, 0, 4,  8, 12, m[s[0]], m[s[1]]);
                g(v, 1, 5,  9, 13, m[s[2]], m[s[3]]);
                g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
                g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
            }

            for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
        }

        private static void g(long[] v, int a, int b, int c, int d, long x, long y) {
            v[a] += v[b] + x;
            v[d] = Long.rotateRight(v[d] ^ v[a], 32);
            v[c] += v[d];
            v[b] = Long.rotateRight(v[b] ^ v[c], 24);
            v[a] += v[b] + y;
            v[d] = Long.rotateRight(v[d] ^ v[a], 16);
            v[c] += v[d];
            v[b] = Long.rotateRight(v[b] ^ v[c], 63);
        }
    }
}
