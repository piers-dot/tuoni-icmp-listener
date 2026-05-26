# ICMP Covert Channel Plugin for Tuoni C2

A listener plugin that tunnels C2 traffic over ICMP echo request/reply packets, blending with normal ping traffic. Works with all Tuoni payload types (commercial, default, macOS).

## Plugin IDs

| JAR | Plugin ID | Purpose |
|-----|-----------|---------|
| `piersdot-listener-icmp` | `piersdot.listener.agent-reverse-icmp` | ICMP listener + shellcode generation |
| `piersdot-commands-icmp` | `piersdot.commands.icmp` | `sleep`, `sleep-until` commands for ICMP agents |

## Architecture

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

### Two-Layer Encryption

There are two independent encryption layers:

| Layer | Algorithm | Purpose |
|-------|-----------|---------|
| **ICMP transport** | XChaCha20-Poly1305 (24-byte nonce) | Encrypts all data on the wire between shellcode and server. Per-session keys via X25519 key exchange. |
| **Tuoni agent** | AES-128-CBC or AES-128-GCM (agent-dependent) | End-to-end encryption between the Tuoni agent process and the Tuoni server. COM agents use CBC, DEF/.NET agents use GCM, Mac/custom agents have none. |

The ICMP listener strips the transport layer encryption but **does not touch** the Tuoni agent encryption for agents that have their own keys (COM/DEF). For Mac/custom agents that lack agent-level encryption, the listener generates a synthetic CBC key and handles encryption/decryption on their behalf.

### Agent Type Handling

The listener tracks whether each agent owns its own AES key (`agentOwnsKey` flag on `IcmpSession`):

| Agent Type | `isGcmAgent` | `agentOwnsKey` | Command Path | Result Path |
|------------|--------------|----------------|--------------|-------------|
| **COM** (Windows/Linux commercial) | `false` | `true` | Pass encrypted `0x93` TLV through as-is | Pass encrypted result through to `submitSerializedRequest` |
| **DEF** (Windows .NET) | `true` | `true` | Convert CBC-encrypted commands to GCM | Decrypt GCM, re-encrypt as CBC, submit |
| **Mac/Custom** | `false` | `false` | Decrypt CBC, deliver plaintext TLV | Wrap plaintext in CBC via bridge, submit |

### Key Design Decisions

- **Native helper process** handles raw ICMP sockets (requires root/CAP_NET_RAW), communicates with the Java plugin via JSON over stdin/stdout.
- **Reply padding** matches request size to avoid IDS detection based on asymmetric packet sizes.
- **Session persistence** survives server restarts -- sessions are written to disk with HMAC integrity and resubscribed on first poll after restart.
- **System property IPC** bridges the command plugin and listener plugin across PF4J classloader boundaries (`icmp.beacon.update.*`).
- **COM agent passthrough** -- COM agents handle their own AES encryption. The listener passes encrypted commands and results through without intermediate decrypt/re-encrypt. This keeps the ICMP transport transparent.
- **Synthetic CBC keys** -- Mac/custom agents have no built-in encryption, but Tuoni's CryptoService always encrypts commands. The listener generates a CBC key, re-registers the agent with it, and handles encryption on the agent's behalf.

## Crypto (ICMP Transport Layer)

| Primitive | Usage |
|-----------|-------|
| X25519 | ECDH key agreement (per-session ephemeral + server identity) |
| XChaCha20-Poly1305 | Packet encryption (24-byte nonce, 16-byte tag) |
| Blake2b-256 | KDF for session keys, daily init keys, timestamp masks |
| HKDF | `"icmp-c2-key-v1" || ecdh_secret` |

Daily key rotation with a +/-1 day window allows agents to reconnect across midnight boundaries.

## Getting Started

### From Releases (recommended)

Download the pre-built JARs from the [Releases](../../releases) page and deploy:

```bash
# Download latest release artifacts
gh release download --repo piers-dot/tuoni-icmp-listener --pattern "*.jar" --dir /tmp/icmp-plugins/

# Deploy to Tuoni server
scp /tmp/icmp-plugins/*.jar server:/srv/tuoni/plugins/server/
ssh server "docker restart tuoni-server"
```

Create a listener in the Tuoni UI with the `host` field set to the server's IP address.

### Building from Source

#### Prerequisites

- Java 21+
- Gradle
- C compiler (for shellcode and native helper)
- MinGW cross-compiler (for Windows shellcode only)

#### Build the Plugin JARs

```bash
# Build both JARs (sdk-stub builds automatically)
./gradlew assemble
```

Output: `build/libs/piersdot-listener-icmp-0.1.0.jar` and `build/libs/piersdot-commands-icmp-0.1.0.jar`

#### Build Shellcode (optional — pre-built binaries are in `src/main/resources/native/`)

**Windows** (requires MinGW cross-compiler):
```bash
cd shellcode-windows
mkdir -p build-x64 && cd build-x64
cmake .. -DCMAKE_TOOLCHAIN_FILE=../mingw-x64.cmake
make
```

**Linux:**
```bash
cd shellcode-linux && mkdir -p build && cd build && cmake .. && make
```

**BSD:**
```bash
cd shellcode-bsd && mkdir -p build && cd build && cmake .. && make
```

**macOS:** The macOS shellcode (`shellcode-mac/src/icmp_implant.c`) is a standalone ICMP implant using raw sockets directly.

#### Build the Native Helper (optional — pre-built binaries are in `src/main/resources/native/`)

```bash
cd native-helper && mkdir -p build && cd build && cmake .. && make
```

Copy output to `src/main/resources/native/icmp_listener_helper_{x64,arm64}`.

#### Deploy

```bash
scp build/libs/piersdot-*-icmp-*.jar server:/srv/tuoni/plugins/server/
ssh server "docker restart tuoni-server"
```

Create a listener in the Tuoni UI with the `host` field set to the server's IP address.

## Commands

### sleep

Change the agent's ICMP beacon interval.

```
sleep 30          # 30 second interval
sleep 10 5        # 10-15 seconds (10s base + 5s random jitter)
```

### sleep-until

Pause beacons until a specific time.

```
sleep-until 2025-06-01T09:00:00Z    # ISO 8601
sleep-until 1748772000               # UNIX timestamp
```

## Project Structure

```
icmp-plugin/
  build.gradle.kts              # Two shadow JARs: listener + commands
  settings.gradle.kts
  src/main/java/
    com/icmpc2/plugin/
      IcmpListenerPlugin.java    # Listener plugin entry point
      IcmpCommandPlugin.java     # sleep / sleep-until command templates
      listener/
        IcmpListener.java        # Listener lifecycle, shellcode gen, native helper
        IcmpSession.java         # Per-agent session state, fragmentation, encryption flags
        IcmpSessionManager.java  # Routing, persistence, agent-type-aware command/result handling
      protocol/
        IcmpCovertPacket.java    # Message types and flags
        PacketCodec.java         # Encrypt/decrypt with padding
      crypto/
        CryptoEngine.java        # X25519 keypair management
        ProtocolKeyDerivation.java  # Blake2b KDF, daily key rotation
        XChaCha20Poly1305.java   # AEAD cipher
      util/
        ShellcodeUtil.java       # Resource loading, marker patching
  src/main/resources/
    native/                      # Prebuilt binaries
      icmp_shellcode_x64.bin     # Windows x64 agent shellcode
      icmp_shellcode_x86.bin     # Windows x86 agent shellcode
      icmp_listener_helper_x64   # Linux ICMP packet sniffer
      icmp_listener_helper_arm64 # macOS ICMP packet sniffer
    META-INF/services/           # PF4J service loaders
  shellcode-windows/             # Windows shellcode (IcmpSendEcho + named pipe IPC)
    src/
      shellcode_main.c           # Beacon loop, pipe command/result relay
      icmp_transport.c           # IcmpSendEcho-based transport
      shellcode_proto.c          # XChaCha20 protocol encode/decode, key exchange
      pipe_ipc.c                 # Named pipe IPC with Tuoni agent
      win_api.c                  # Dynamic Windows API resolution via PEB walking
  shellcode-linux/               # Linux shellcode (raw socket + Unix domain IPC)
    src/
      shellcode_main.c           # Beacon loop
      icmp_transport.c           # Raw ICMP socket transport
      shellcode_proto.c          # XChaCha20 protocol
      linux_ipc.c                # Unix domain socket IPC
      linux_syscall.c            # Direct syscall wrappers
  shellcode-bsd/                 # BSD shellcode (raw socket + Unix domain IPC)
    src/
      shellcode_main.c
      icmp_transport.c
      shellcode_proto.c
      bsd_ipc.c
      bsd_syscall.c
  shellcode-mac/                 # macOS standalone ICMP implant
    src/
      icmp_implant.c             # All-in-one implant (no pipe IPC)
  native-helper/                 # ICMP packet sniffer (server-side, cross-platform)
    src/main.c
  agent/                         # Third-party crypto (Monocypher)
  sdk-stub/                      # Tuoni SDK interface stubs for compilation
```
