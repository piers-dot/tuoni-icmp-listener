# Shellcode

Per-OS position-independent shellcode that handles ICMP transport between the agent process and the C2 server. Each platform has a dedicated implementation tailored to its networking and IPC primitives.

## Windows

Location: `shellcode-windows/`

Uses `IcmpSendEcho` for ICMP transport and named pipes for IPC with the Tuoni agent process. Position-independent code with dynamic Windows API resolution via PEB walking (no import table).

### Source Files

| File | Purpose |
|------|---------|
| `shellcode_main.c` | Beacon loop, pipe command/result relay |
| `icmp_transport.c` | IcmpSendEcho-based ICMP transport |
| `shellcode_proto.c` | XChaCha20 protocol encode/decode, key exchange |
| `pipe_ipc.c` | Named pipe IPC with Tuoni agent |
| `win_api.c` | Dynamic Windows API resolution via PEB walking |

### Build (MinGW cross-compiler)

```bash
cd shellcode-windows
mkdir -p build-x64 && cd build-x64
cmake .. -DCMAKE_TOOLCHAIN_FILE=../mingw-x64.cmake
make
```

Output: `icmp_shellcode_x64.bin` and `icmp_shellcode_x86.bin`

## Linux

Location: `shellcode-linux/`

Uses raw ICMP sockets and Unix domain socket IPC. Direct syscall wrappers (no libc dependency).

### Source Files

| File | Purpose |
|------|---------|
| `shellcode_main.c` | Beacon loop |
| `icmp_transport.c` | Raw ICMP socket transport |
| `shellcode_proto.c` | XChaCha20 protocol |
| `linux_ipc.c` | Unix domain socket IPC |
| `linux_syscall.c` | Direct syscall wrappers |

### Build

```bash
cd shellcode-linux
mkdir -p build && cd build
cmake ..
make
```

## macOS

Location: `shellcode-mac/`

Standalone ICMP implant (`icmp_implant.c`) that uses raw sockets directly — no separate IPC layer. This is an all-in-one design since macOS agents use the Mach-O dylib loading pattern rather than named pipes.

## BSD

Location: `shellcode-bsd/`

Similar to Linux but with BSD-specific syscall wrappers and socket APIs.

### Source Files

| File | Purpose |
|------|---------|
| `shellcode_main.c` | Beacon loop |
| `icmp_transport.c` | Raw ICMP socket transport |
| `shellcode_proto.c` | XChaCha20 protocol |
| `bsd_ipc.c` | Unix domain socket IPC |
| `bsd_syscall.c` | BSD syscall wrappers |

### Build

```bash
cd shellcode-bsd
mkdir -p build && cd build
cmake ..
make
```

## Native Helper (Server-Side)

Location: `native-helper/`

The native helper runs on the server and handles raw ICMP packet capture/injection. Communicates with the Java plugin via JSON over stdin/stdout. Requires root or `CAP_NET_RAW`.

```bash
cd native-helper
mkdir -p build && cd build
cmake ..
make
```

Output: `icmp_listener_helper` — deploy as `icmp_listener_helper_{x64,arm64}` in `src/main/resources/native/`.

## Crypto Library

All shellcode implementations use [Monocypher](https://monocypher.org/) (vendored in `agent/`) for X25519, XChaCha20-Poly1305, and Blake2b. Monocypher is a single-file crypto library designed for embedded/constrained environments.
