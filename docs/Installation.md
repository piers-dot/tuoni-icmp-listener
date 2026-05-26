# Installation

## Prerequisites

- Java 21+
- Gradle
- For shellcode: platform-specific C compiler (MinGW for Windows cross-compilation, gcc/clang for native)
- For native helper: C compiler (runs server-side, needs raw socket capability)

## Building the Plugin JARs

```bash
# Build both JARs (sdk-stub builds automatically)
./gradlew assemble
```

Output:
- `build/libs/piersdot-listener-icmp-0.1.0.jar`
- `build/libs/piersdot-commands-icmp-0.1.0.jar`

## Building the Shellcode

### Windows (MinGW cross-compiler)

```bash
cd shellcode-windows
mkdir -p build-x64 && cd build-x64
cmake .. -DCMAKE_TOOLCHAIN_FILE=../mingw-x64.cmake
make
```

Output: `icmp_shellcode_x64.bin` — copy to `src/main/resources/native/`.

### Linux

```bash
cd shellcode-linux
mkdir -p build && cd build
cmake ..
make
```

### macOS

The macOS shellcode (`shellcode-mac/src/icmp_implant.c`) is a standalone ICMP implant that uses raw sockets directly (no named pipe IPC).

### BSD

```bash
cd shellcode-bsd
mkdir -p build && cd build
cmake ..
make
```

## Building the Native Helper

The native helper handles raw ICMP sockets on the server side (requires root/`CAP_NET_RAW`).

```bash
cd native-helper
mkdir -p build && cd build
cmake ..
make
```

Output: `icmp_listener_helper` — copy to `src/main/resources/native/icmp_listener_helper_{x64,arm64}`.

## Deployment

```bash
cp build/libs/piersdot-*-icmp-*.jar /srv/tuoni/plugins/server/
docker restart tuoni-server
```

## Creating a Listener

In the Tuoni UI, create a new listener and select the ICMP type. Set the `host` field to the server's IP address. The native helper process will be extracted and started automatically — it requires root or `CAP_NET_RAW` capability to open raw ICMP sockets.
