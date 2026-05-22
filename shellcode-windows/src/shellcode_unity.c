/*
 * Unity build: all shellcode sources compiled as one translation unit.
 *
 * This eliminates MinGW's .refptr indirection for cross-TU globals
 * (specifically the `api` struct), which would create absolute address
 * relocations that break position-independent shellcode.
 *
 * Monocypher is intentionally excluded — it has no cross-references
 * to our globals and compiles cleanly as a separate TU.
 */

#include "crt_stubs.c"
#include "win_api.c"
#include "shellcode_proto.c"
#include "pipe_ipc.c"
#include "icmp_transport.c"
#include "shellcode_main.c"
