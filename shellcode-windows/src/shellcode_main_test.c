/*
 * MINIMAL TEST: just resolve APIs + write a debug file + sleep forever.
 * This isolates whether the shellcode framework can invoke our code.
 */

#include "win_api.h"
#include "pipe_ipc.h"
#include "icmp_transport.h"
#include "shellcode_proto.h"

/* Pipe name marker — must exist for the plugin to patch */
static char pipe_name_buf[64] = "ICMP_PIPE_NAME_MARKER_REPLACE_ME_000000000000000000000000000";

void __attribute__((section(".text$A"), stdcall)) shellcode_entry(void)
{
    /* Step 1: Resolve APIs */
    int rc = sc_resolve_apis();

    /* Step 2: If API resolution succeeded, write debug file */
    if (rc == 0) {
        char path[] = "C:\\sc_TEST.bin";
        HANDLE f = api.CreateFileA(path, GENERIC_WRITE, 0, 0, 2, 0x80, 0);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w;
            char msg[] = "API_OK";
            api.WriteFile(f, msg, 6, &w, 0);
            api.CloseHandle(f);
        }
    } else {
        /* API resolution failed — try to signal via return code encoding.
         * Write the error code to a fixed path using a different method. */
        /* We can't do anything without APIs — just return. */
    }

    /* Step 3: Connect to pipe (to keep agent happy) */
    if (rc == 0) {
        pipe_ctx_t pipe;
        if (pipe_connect(&pipe, pipe_name_buf, 10000) == 0) {
            char path2[] = "C:\\sc_PIPE.bin";
            HANDLE f = api.CreateFileA(path2, GENERIC_WRITE, 0, 0, 2, 0x80, 0);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD w;
                char msg[] = "PIPE_OK";
                api.WriteFile(f, msg, 7, &w, 0);
                api.CloseHandle(f);
            }

            /* Read initial config */
            uint8_t *config_data = 0;
            uint32_t config_len = 0;
            int cfg_rc = pipe_read_initial_config(&pipe, &config_data, &config_len);

            char path3[] = "C:\\sc_CFG.bin";
            HANDLE f3 = api.CreateFileA(path3, GENERIC_WRITE, 0, 0, 2, 0x80, 0);
            if (f3 != INVALID_HANDLE_VALUE) {
                DWORD w;
                api.WriteFile(f3, &cfg_rc, 4, &w, 0);
                api.WriteFile(f3, &config_len, 4, &w, 0);
                if (config_data && config_len > 0 && config_len <= 256)
                    api.WriteFile(f3, config_data, config_len, &w, 0);
                api.CloseHandle(f3);
            }
            if (config_data) api.VirtualFree(config_data, 0, MEM_RELEASE);
        }
    }

    /* Step 4: Sleep forever */
    if (rc == 0) {
        while (1) api.Sleep(5000);
    }
}
