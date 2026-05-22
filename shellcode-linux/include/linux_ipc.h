#ifndef LINUX_IPC_H
#define LINUX_IPC_H

#include "linux_syscall.h"

/*
 * POSIX FIFO IPC for communicating with the Tuoni DEF agent.
 *
 * On Linux, the DEF agent creates two FIFOs using mkfifo():
 *   /tmp/<pipeName>   — DEF agent reads, shellcode writes
 *   /tmp/<pipeName>_  — DEF agent writes, shellcode reads
 *
 * Messages are framed as: [length:4 LE] [data:N]
 * TLV protocol is identical to the Windows named pipe protocol.
 */

/* TLV message types for IPC protocol */
#define IPC_TLV_LISTENER_CONF      0x20
#define IPC_TLV_METADATA_REQUEST   0x21
#define IPC_TLV_RESULT_REQUEST     0x22
#define IPC_TLV_SERVER_DATA        0x23
#define IPC_TLV_IS_IT_REQUEST      0x01
#define IPC_TLV_SEQUENCE           0x02
#define IPC_TLV_DATA               0x04

/* IPC context — dual FIFO file descriptors */
typedef struct {
    int      read_fd;           /* FIFO we read from: /tmp/<name>_ */
    int      write_fd;          /* FIFO we write to:  /tmp/<name>  */
    char     fifo_path_w[256];  /* Write FIFO path */
    char     fifo_path_r[256];  /* Read FIFO path  */
    uint32_t seq_counter;
} ipc_ctx_t;

int  ipc_connect(ipc_ctx_t *ctx, const char *pipe_name, int timeout_ms);
void ipc_init_from_fds(ipc_ctx_t *ctx, int write_fd, int read_fd);
void ipc_close(ipc_ctx_t *ctx);

int  ipc_read_msg(ipc_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len);
int  ipc_write_msg(ipc_ctx_t *ctx, const uint8_t *data, uint32_t len);

int  ipc_read_initial_config(ipc_ctx_t *ctx, uint8_t **out_config, uint32_t *out_len);
int  ipc_request_metadata(ipc_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len);
int  ipc_request_metadata_timed(ipc_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len, int timeout_ms);
int  ipc_request_result(ipc_ctx_t *ctx, uint8_t **out_result, uint32_t *out_len);
int  ipc_deliver_server_data(ipc_ctx_t *ctx, const uint8_t *data, uint32_t len);
int  ipc_has_data(ipc_ctx_t *ctx);

#endif /* LINUX_IPC_H */
