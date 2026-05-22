package com.icmpc2.plugin.crypto;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;

/**
 * Crypto engine for the ICMP listener plugin.
 * Handles X25519 key exchange and key derivation for session encryption.
 *
 * The server maintains a long-lived identity keypair. Ephemeral keypairs
 * are generated per-session for forward secrecy.
 */
public class CryptoEngine {

    private final byte[] identityPublicKey;
    private final byte[] identityPrivateKey;

    /** Generate a fresh random X25519 identity keypair. */
    public CryptoEngine() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            KeyPair kp = kpg.generateKeyPair();

            /* Extract raw key bytes */
            identityPrivateKey = kp.getPrivate().getEncoded();
            identityPublicKey = extractX25519PublicKeyRaw(kp.getPublic());
        } catch (Exception e) {
            throw new RuntimeException("Failed to initialize crypto engine", e);
        }
    }

    /**
     * Reconstruct from previously persisted key material.
     * @param pkcs8PrivateKey  PKCS#8-encoded X25519 private key
     * @param rawPublicKey     32-byte raw X25519 public key
     */
    public CryptoEngine(byte[] pkcs8PrivateKey, byte[] rawPublicKey) {
        this.identityPrivateKey = pkcs8PrivateKey.clone();
        this.identityPublicKey = rawPublicKey.clone();
    }

    public byte[] getPublicKey() {
        return identityPublicKey.clone();
    }

    /** Return the PKCS#8-encoded identity private key for persistence. */
    public byte[] getPrivateKeyEncoded() {
        return identityPrivateKey.clone();
    }

    /**
     * Generate ephemeral X25519 keypair. Returns the raw 32-byte public key
     * in publicKeyOut and the full PKCS8-encoded private key.
     */
    public byte[] generateKeyPairReturnPrivate(byte[] publicKeyOut) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            KeyPair kp = kpg.generateKeyPair();

            byte[] rawPub = extractX25519PublicKeyRaw(kp.getPublic());
            System.arraycopy(rawPub, 0, publicKeyOut, 0, Math.min(rawPub.length, 32));

            return kp.getPrivate().getEncoded();
        } catch (Exception e) {
            throw new RuntimeException("Key generation failed", e);
        }
    }

    /**
     * Derive shared secret from PKCS8-encoded private key and 32-byte raw remote public key.
     * Applies Blake2b KDF matching the C agent: blake2b-256("icmp-c2-key-v1" || raw_ecdh_secret)
     */
    public void deriveSharedSecret(byte[] sharedOut, byte[] pkcs8PrivateKey, byte[] remotePublicKey) {
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");

            /* Reconstruct private key from PKCS8 encoding */
            PKCS8EncodedKeySpec privSpec = new PKCS8EncodedKeySpec(pkcs8PrivateKey);
            PrivateKey privKey = kf.generatePrivate(privSpec);

            /* Reconstruct remote public key */
            X509EncodedKeySpec pubSpec = wrapX25519PublicKey(remotePublicKey);
            PublicKey pubKey = kf.generatePublic(pubSpec);

            /* Perform ECDH */
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(privKey);
            ka.doPhase(pubKey, true);
            byte[] rawSecret = ka.generateSecret();

            /* KDF: blake2b-256("icmp-c2-key-v1" || raw_secret) — matches C agent */
            byte[] derived = ProtocolKeyDerivation.Blake2b.hash(32,
                "icmp-c2-key-v1".getBytes(), rawSecret);
            System.arraycopy(derived, 0, sharedOut, 0, 32);
        } catch (Exception e) {
            throw new RuntimeException("Key agreement failed", e);
        }
    }

    /**
     * Extract 32-byte raw X25519 public key from Java's encoded format.
     * Java's X25519 public key encoding is: ASN.1 header (12 bytes) + 32 raw bytes
     */
    private static byte[] extractX25519PublicKeyRaw(PublicKey key) {
        byte[] encoded = key.getEncoded();
        if (encoded.length == 32) return encoded;
        /* X509 encoded X25519 key has 12-byte ASN.1 prefix */
        byte[] raw = new byte[32];
        System.arraycopy(encoded, encoded.length - 32, raw, 0, 32);
        return raw;
    }

    /**
     * Wrap a 32-byte raw X25519 public key into X509EncodedKeySpec.
     */
    private static X509EncodedKeySpec wrapX25519PublicKey(byte[] rawKey) {
        /* ASN.1 DER encoding for X25519 public key:
           SEQUENCE { SEQUENCE { OID 1.3.101.110 } BIT STRING { raw_key } } */
        byte[] prefix = {
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65,
            0x6E, 0x03, 0x21, 0x00
        };

        byte[] encoded;
        if (rawKey.length == 32) {
            encoded = new byte[prefix.length + 32];
            System.arraycopy(prefix, 0, encoded, 0, prefix.length);
            System.arraycopy(rawKey, 0, encoded, prefix.length, 32);
        } else {
            encoded = rawKey;
        }
        return new X509EncodedKeySpec(encoded);
    }
}
