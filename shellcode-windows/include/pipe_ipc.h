#ifndef SHELLCODE_PIPE_IPC_H
#define SHELLCODE_PIPE_IPC_H

/*
 * Named pipe IPC for communicating with the Tuoni default agent.
 *
 * The agent creates a named pipe server; the shellcode connects as client.
 * Messages are framed as: [length:4 LE] [data:N]
 *
 * TLV message types (shellcode → agent):
 *   0x21 = METADATA_REQUEST: ask agent for its metadata
 *   0x22 = RESULT_REQUEST:   ask agent for pending results
 *   0x23 = SERVER_DATA:      deliver server commands to agent
 *
 * The agent responds on the same pipe connection.
 */

#include "win_api.h"

/* TLV message types for pipe protocol */
#define PIPE_TLV_METADATA_REQUEST    0x21
#define PIPE_TLV_RESULT_REQUEST      0x22
#define PIPE_TLV_SERVER_DATA         0x23
#define PIPE_TLV_LISTENER_NEW_CONF   0x20
#define PIPE_TLV_IS_IT_REQUEST       0x01
#define PIPE_TLV_SEQUENCE            0x02
#define PIPE_TLV_DATA                0x04

/* Pipe context */
typedef struct {
    HANDLE pipe_handle;
    char   pipe_path[256];  /* \\.\pipe\<name> */
    uint32_t seq_counter;
} pipe_ctx_t;

/* Connect to the agent's named pipe. Returns 0 on success. */
int pipe_connect(pipe_ctx_t *ctx, const char *pipe_name, int timeout_ms);

/* Close the pipe connection. */
void pipe_close(pipe_ctx_t *ctx);

/* Read a length-prefixed message from the pipe.
 * Allocates buffer via VirtualAlloc; caller must VirtualFree.
 * Returns 0 on success, sets *out_data and *out_len. */
int pipe_read_msg(pipe_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len);

/* Write a length-prefixed message to the pipe. */
int pipe_write_msg(pipe_ctx_t *ctx, const uint8_t *data, uint32_t len);

/* Read the initial config TLV that the agent sends upon connection. */
int pipe_read_initial_config(pipe_ctx_t *ctx, uint8_t **out_config, uint32_t *out_len);

/* Send a METADATA_REQUEST to the agent, receive response.
 * Returns 0 on success, fills out_metadata (caller frees). */
int pipe_request_metadata(pipe_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len);

/* Send a RESULT_REQUEST to the agent, receive response.
 * Returns 0 on success, fills out_result (may be empty). */
int pipe_request_result(pipe_ctx_t *ctx, uint8_t **out_result, uint32_t *out_len);

/* Send a METADATA_REQUEST with timeout (uses PeekNamedPipe polling).
 * Returns 0 on success, 1 on timeout, -1 on error. */
int pipe_request_metadata_timed(pipe_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len, int timeout_ms);

/* Deliver server data (commands) to the agent. */
int pipe_deliver_server_data(pipe_ctx_t *ctx, const uint8_t *data, uint32_t len);

/* Non-blocking: check if any data is available on the pipe.
 * Returns 1 if data available, 0 if not, -1 on error. */
int pipe_has_data(pipe_ctx_t *ctx);

/* Non-blocking read: if data is available, read the next length-prefixed message.
 * Returns 0 on success (data read), 1 if nothing available, -1 on error. */
int pipe_read_available(pipe_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len);

/* Send a data request (TLV 0xA2) with the given seqNr.
 * Does NOT increment seq_counter — caller manages that. */
int pipe_send_data_request(pipe_ctx_t *ctx, uint32_t seq);

/* Read pipe messages until we find one whose seqNr child matches expected_seq.
 * Non-matching messages are discarded. Uses PeekNamedPipe for timeout.
 * Returns 0 on match (out_data set), 1 on timeout, -1 on pipe error.
 * On success, extracts the DATA child (0x04) into out_data/out_len. */
int pipe_read_response_by_seq(pipe_ctx_t *ctx, uint32_t expected_seq,
                               uint8_t **out_data, uint32_t *out_len,
                               int timeout_ms);

#endif /* SHELLCODE_PIPE_IPC_H */
