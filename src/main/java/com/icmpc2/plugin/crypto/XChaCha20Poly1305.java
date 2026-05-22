package com.icmpc2.plugin.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;

public final class XChaCha20Poly1305 {

    private static final SecureRandom RANDOM = new SecureRandom();
    public static final int KEY_SIZE = 32;
    public static final int NONCE_SIZE = 24;
    public static final int TAG_SIZE = 16;

    private XChaCha20Poly1305() {}

    public static byte[] generateNonce() {
        byte[] nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        return nonce;
    }

    public static byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] ad) {
        if (key.length != KEY_SIZE) throw new IllegalArgumentException("Key must be 32 bytes");
        if (nonce.length != NONCE_SIZE) throw new IllegalArgumentException("Nonce must be 24 bytes");

        try {
            byte[] subkey = hchacha20(key, nonce);
            byte[] ietfNonce = new byte[12];
            System.arraycopy(nonce, 16, ietfNonce, 4, 8);

            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(subkey, "ChaCha20"),
                new IvParameterSpec(ietfNonce));
            if (ad != null && ad.length > 0)
                cipher.updateAAD(ad);

            return cipher.doFinal(plaintext);
        } catch (Exception e) {
            throw new RuntimeException("XChaCha20-Poly1305 encrypt failed", e);
        }
    }

    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] ad) {
        if (key.length != KEY_SIZE) throw new IllegalArgumentException("Key must be 32 bytes");
        if (nonce.length != NONCE_SIZE) throw new IllegalArgumentException("Nonce must be 24 bytes");
        if (ciphertext.length < TAG_SIZE) return null;

        try {
            byte[] subkey = hchacha20(key, nonce);
            byte[] ietfNonce = new byte[12];
            System.arraycopy(nonce, 16, ietfNonce, 4, 8);

            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec(subkey, "ChaCha20"),
                new IvParameterSpec(ietfNonce));
            if (ad != null && ad.length > 0)
                cipher.updateAAD(ad);

            return cipher.doFinal(ciphertext);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * HChaCha20: derives a 256-bit subkey from a 256-bit key and 128-bit input.
     * This is the XChaCha20 subkey derivation step (RFC draft-irtf-cfrg-xchacha).
     * Matches Monocypher's internal HChaCha20 used by crypto_aead_lock/unlock.
     */
    static byte[] hchacha20(byte[] key, byte[] input) {
        int[] state = new int[16];

        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;

        ByteBuffer kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 8; i++) state[4 + i] = kb.getInt();

        ByteBuffer ib = ByteBuffer.wrap(input).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 4; i++) state[12 + i] = ib.getInt();

        for (int i = 0; i < 10; i++) {
            quarterRound(state, 0, 4,  8, 12);
            quarterRound(state, 1, 5,  9, 13);
            quarterRound(state, 2, 6, 10, 14);
            quarterRound(state, 3, 7, 11, 15);
            quarterRound(state, 0, 5, 10, 15);
            quarterRound(state, 1, 6, 11, 12);
            quarterRound(state, 2, 7,  8, 13);
            quarterRound(state, 3, 4,  9, 14);
        }

        byte[] out = new byte[32];
        ByteBuffer ob = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        ob.putInt(state[0]);
        ob.putInt(state[1]);
        ob.putInt(state[2]);
        ob.putInt(state[3]);
        ob.putInt(state[12]);
        ob.putInt(state[13]);
        ob.putInt(state[14]);
        ob.putInt(state[15]);

        return out;
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] ^= s[a]; s[d] = Integer.rotateLeft(s[d], 16);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = Integer.rotateLeft(s[b], 12);
        s[a] += s[b]; s[d] ^= s[a]; s[d] = Integer.rotateLeft(s[d], 8);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = Integer.rotateLeft(s[b], 7);
    }
}
