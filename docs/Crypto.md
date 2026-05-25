# Cryptography

## ICMP Transport Layer

All data on the wire between the shellcode and the server is encrypted with XChaCha20-Poly1305.

### Primitives

| Primitive | Usage |
|-----------|-------|
| X25519 | ECDH key agreement (per-session ephemeral + server identity) |
| XChaCha20-Poly1305 | Packet encryption (24-byte nonce, 16-byte tag) |
| Blake2b-256 | KDF for session keys, daily init keys, timestamp masks |
| HKDF | `"icmp-c2-key-v1" \|\| ecdh_secret` |

### Key Exchange

Each new agent session performs an X25519 ECDH key exchange:

1. Agent shellcode generates an ephemeral X25519 keypair
2. Sends public key to server in an init packet (encrypted with daily init key)
3. Server computes shared secret from agent's ephemeral public key + server's identity private key
4. Both sides derive session keys via HKDF with Blake2b-256

### Daily Key Rotation

Init keys rotate daily based on the server's identity key and the current date. A +/-1 day window is accepted, allowing agents to reconnect across midnight boundaries without requiring a new key exchange.

### Packet Format

Each ICMP data payload contains:

```
[24-byte nonce][encrypted payload][16-byte Poly1305 tag]
```

Reply packets are padded to match the request packet size, avoiding IDS detection based on asymmetric ICMP echo request/reply sizes.

## Agent-Level Encryption

Independent of the ICMP transport, Tuoni agents may have their own encryption:

| Agent Type | Encryption | Listener Handling |
|------------|-----------|-------------------|
| COM (commercial) | AES-128-CBC | Passthrough — listener does not decrypt/re-encrypt |
| DEF (.NET) | AES-128-GCM | Convert between CBC (server) and GCM (agent) |
| Mac/Custom | None | Listener generates synthetic CBC key, handles encryption |

### Synthetic Keys for Custom Agents

Mac and custom agents have no built-in encryption, but Tuoni's `CryptoService` always encrypts commands with AES-128-CBC. The listener:

1. Generates a random CBC key on first contact
2. Re-registers the agent with the Tuoni SDK using this key
3. Decrypts commands from the server, delivers plaintext to the agent
4. Encrypts agent results before submitting to the SDK

This is transparent to both the agent and the server.
