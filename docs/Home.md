# ICMP Covert Channel Plugin for Tuoni C2

A listener plugin that tunnels C2 traffic over ICMP echo request/reply packets, blending with normal ping traffic. Works with all Tuoni payload types — commercial (COM), default (.NET), and macOS custom agents.

## Documentation

- **[Installation](Installation.md)** — Build from source, compile shellcode, deploy
- **[Architecture](Architecture.md)** — Protocol stack, encryption layers, agent type handling
- **[Crypto](Crypto.md)** — X25519 key exchange, XChaCha20-Poly1305, daily key rotation
- **[Commands](Commands.md)** — Sleep and sleep-until commands for ICMP agents
- **[Shellcode](Shellcode.md)** — Per-OS shellcode builds (Windows, Linux, macOS, BSD)

## Quick Start

```bash
# Build both plugin JARs
./gradlew assemble

# Deploy to Tuoni server
cp build/libs/piersdot-*-icmp-*.jar /srv/tuoni/plugins/server/
docker restart tuoni-server
```

Create a listener in the Tuoni UI with the `host` field set to the server's IP address.

## Components

| Component | Type | Purpose |
|-----------|------|---------|
| `piersdot-listener-icmp-0.1.0.jar` | Server plugin | ICMP listener + shellcode generation |
| `piersdot-commands-icmp-0.1.0.jar` | Server plugin | `sleep`, `sleep-until` commands for ICMP agents |

## Plugin IDs

| JAR | Plugin ID |
|-----|-----------|
| `piersdot-listener-icmp` | `piersdot.listener.agent-reverse-icmp` |
| `piersdot-commands-icmp` | `piersdot.commands.icmp` |

## Key Features

- **Two-layer encryption**: XChaCha20-Poly1305 transport encryption + agent-level AES (where applicable)
- **Cross-platform shellcode**: Windows (x86/x64), Linux (x64), macOS (arm64/x64), BSD
- **Agent type transparency**: Works with COM, DEF, and Mac/custom agents with automatic crypto handling
- **Session persistence**: Survives server restarts with HMAC-verified disk persistence
- **Reply padding**: Matches ICMP reply size to request size, avoiding IDS detection
- **Daily key rotation**: Automatic key rotation with +/-1 day window for midnight reconnection
