/*
 * Unity build: all BSD shellcode sources compiled as one translation unit.
 *
 * This ensures all global symbols are resolved at compile time (no PLT/GOT
 * indirection), which is critical for position-independent shellcode.
 *
 * Monocypher is excluded — it has no cross-references to our globals.
 */

#include "crt_stubs.c"
#include "bsd_syscall.c"
#include "shellcode_proto.c"
#include "bsd_ipc.c"
#include "icmp_transport.c"
#include "shellcode_main.c"
