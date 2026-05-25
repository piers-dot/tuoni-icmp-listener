# Architecture

## Protocol Stack

```
Agent process (COM / DEF / Mac custom)
  |  Named pipe (Windows) or custom IPC (Mac/Linux/BSD)
  v
ICMP Shellcode (per-OS position-independent code)
  |  ICMP echo request/reply (XChaCha20-Poly1305 encrypted)
  v
Native Helper (icmp_listener_helper)
  |  JSON over stdin/stdout
  v
IcmpListener (Java plugin)
  |  Demux by source IP, fragment reassembly
  v
IcmpSessionManager
  |  Per-agent sessions, command routing, result submission
  v
Tuoni SDK (submitSerializedRequest / command queue)
```

## Two-Layer Encryption

| Layer | Algorithm | Purpose |
|-------|-----------|---------|
| **ICMP transport** | XChaCha20-Poly1305 (24-byte nonce) | Encrypts all data on the wire between shellcode and server. Per-session keys via X25519 key exchange. |
| **Tuoni agent** | AES-128-CBC or AES-128-GCM (agent-dependent) | End-to-end encryption between Tuoni agent process and server. COM agents use CBC, DEF/.NET agents use GCM, Mac/custom agents have none. |

The ICMP listener strips the transport layer but does not touch the Tuoni agent encryption for agents with their own keys (COM/DEF). For Mac/custom agents lacking agent-level encryption, the listener generates a synthetic CBC key and handles encryption on their behalf.

## Agent Type Handling

The listener tracks whether each agent owns its own AES key (`agentOwnsKey` flag on `IcmpSession`):

| Agent Type | `isGcmAgent` | `agentOwnsKey` | Command Path | Result Path |
|------------|--------------|----------------|--------------|-------------|
| **COM** (Windows/Linux commercial) | `false` | `true` | Pass encrypted `0x93` TLV through as-is | Pass encrypted result through to `submitSerializedRequest` |
| **DEF** (Windows .NET) | `true` | `true` | Convert CBC-encrypted commands to GCM | Decrypt GCM, re-encrypt as CBC, submit |
| **Mac/Custom** | `false` | `false` | Decrypt CBC, deliver plaintext TLV | Wrap plaintext in CBC via bridge, submit |

## Key Design Decisions

- **Native helper process** handles raw ICMP sockets (requires root/`CAP_NET_RAW`), communicates with the Java plugin via JSON over stdin/stdout
- **Reply padding** matches request size to avoid IDS detection based on asymmetric packet sizes
- **Session persistence** survives server restarts — sessions written to disk with HMAC integrity, resubscribed on first poll after restart
- **System property IPC** bridges the command plugin and listener plugin across PF4J classloader boundaries (`icmp.beacon.update.*`)
- **COM agent passthrough** — COM agents handle their own AES encryption; the listener passes encrypted commands and results through without intermediate decrypt/re-encrypt
- **Synthetic CBC keys** — Mac/custom agents have no built-in encryption, but Tuoni's `CryptoService` always encrypts commands; the listener generates a CBC key, re-registers the agent with it, and handles encryption on the agent's behalf

## Session Persistence

Sessions are serialized to disk with HMAC integrity verification. On server restart, persisted sessions are loaded and agents automatically reconnect on their next beacon without requiring a new key exchange.

## Fragment Reassembly

ICMP packet size is limited. Large payloads (command results, file downloads) are fragmented by the shellcode into multiple ICMP packets. `IcmpSessionManager` handles reassembly based on sequence numbers and fragment flags before passing complete messages to the Tuoni SDK.
