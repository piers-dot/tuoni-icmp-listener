/*
 * Named pipe IPC client for Tuoni default agent communication.
 *
 * The agent creates the pipe server; we connect as a client.
 * All messages are length-prefixed: [uint32_t LE length] [data bytes]
 */

#include "pipe_ipc.h"

/* ── Inline helpers (no CRT) ─────────────────────────────────── */

static void sc_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

static void sc_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
}

static size_t sc_strlen(const char *s)
{
    size_t len = 0;
    while (*s++) len++;
    return len;
}

/* ── TLV builder (inline, minimal) ───────────────────────────── */

/* TLV format: [type:1] [length:4 LE] [data:N] */
static uint32_t tlv_size(uint32_t data_len)
{
    return 1 + 4 + data_len;
}

static uint32_t tlv_write(uint8_t *buf, uint8_t type, const void *data, uint32_t data_len)
{
    buf[0] = type;
    sc_memcpy(buf + 1, &data_len, 4);
    if (data && data_len > 0)
        sc_memcpy(buf + 5, data, data_len);
    return 5 + data_len;
}

/* Build a parent TLV containing children already serialized in child_buf */
static uint32_t tlv_write_parent(uint8_t *buf, uint8_t type,
                                  const uint8_t *children, uint32_t children_len)
{
    buf[0] = type | 0x80;
    sc_memcpy(buf + 1, &children_len, 4);
    if (children && children_len > 0)
        sc_memcpy(buf + 5, children, children_len);
    return 5 + children_len;
}

/* ── TLV parser (find child by type) ─────────────────────────── */

static int tlv_find_child(const uint8_t *data, uint32_t data_len,
                           uint8_t type, const uint8_t **out_data, uint32_t *out_len)
{
    uint32_t offset = 0;
    /* Skip parent header if present (type byte + 4 byte length) */
    if (data_len > 5) {
        /* Check if first byte looks like a parent TLV type */
        uint32_t parent_len;
        sc_memcpy(&parent_len, data + 1, 4);
        if (parent_len + 5 == data_len) {
            /* This is a parent wrapper — skip it */
            data += 5;
            data_len = parent_len;
        }
    }

    while (offset + 5 <= data_len) {
        uint8_t t = data[offset];
        uint32_t len;
        sc_memcpy(&len, data + offset + 1, 4);
        if (offset + 5 + len > data_len) break;
        if (t == type) {
            *out_data = data + offset + 5;
            *out_len = len;
            return 0;
        }
        offset += 5 + len;
    }
    return -1;
}

/* ── Pipe operations ─────────────────────────────────────────── */

int pipe_connect(pipe_ctx_t *ctx, const char *pipe_name, int timeout_ms)
{
    sc_memset(ctx, 0, sizeof(*ctx));
    ctx->pipe_handle = INVALID_HANDLE_VALUE;

    /* Build pipe path: \\.\pipe\<name> */
    const char prefix[] = "\\\\.\\pipe\\";
    size_t prefix_len = sizeof(prefix) - 1;
    size_t name_len = sc_strlen(pipe_name);
    if (prefix_len + name_len >= sizeof(ctx->pipe_path))
        return -1;
    sc_memcpy(ctx->pipe_path, prefix, prefix_len);
    sc_memcpy(ctx->pipe_path + prefix_len, pipe_name, name_len);
    ctx->pipe_path[prefix_len + name_len] = '\0';

    /* Wait for pipe to become available */
    if (api.WaitNamedPipeA) {
        api.WaitNamedPipeA(ctx->pipe_path, (DWORD)timeout_ms);
    }

    /* Connect to the named pipe */
    ctx->pipe_handle = api.CreateFileA(
        ctx->pipe_path,
        GENERIC_READ | GENERIC_WRITE,
        0, 0, OPEN_EXISTING, 0, 0);

    if (ctx->pipe_handle == INVALID_HANDLE_VALUE)
        return -1;

    return 0;
}

void pipe_close(pipe_ctx_t *ctx)
{
    if (ctx->pipe_handle != INVALID_HANDLE_VALUE) {
        api.CloseHandle(ctx->pipe_handle);
        ctx->pipe_handle = INVALID_HANDLE_VALUE;
    }
}

/* Read exactly `count` bytes from pipe. Returns 0 on success. */
static int pipe_read_exact(pipe_ctx_t *ctx, uint8_t *buf, uint32_t count)
{
    uint32_t total = 0;
    while (total < count) {
        DWORD nread = 0;
        if (!api.ReadFile(ctx->pipe_handle, buf + total, count - total, &nread, 0))
            return -1;
        if (nread == 0) return -1;
        total += nread;
    }
    return 0;
}

int pipe_read_msg(pipe_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len)
{
    /* Read 4-byte length prefix */
    uint32_t msg_len = 0;
    if (pipe_read_exact(ctx, (uint8_t *)&msg_len, 4) != 0)
        return -1;

    if (msg_len == 0) {
        *out_data = 0;
        *out_len = 0;
        return 0;
    }

    /* Allocate buffer for message */
    uint8_t *buf = (uint8_t *)api.VirtualAlloc(0, msg_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return -1;

    if (pipe_read_exact(ctx, buf, msg_len) != 0) {
        api.VirtualFree(buf, 0, MEM_RELEASE);
        return -1;
    }

    *out_data = buf;
    *out_len = msg_len;
    return 0;
}

int pipe_write_msg(pipe_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    /* Write 4-byte length prefix */
    DWORD nwritten = 0;
    if (!api.WriteFile(ctx->pipe_handle, &len, 4, &nwritten, 0) || nwritten != 4)
        return -1;

    /* Write data */
    if (len > 0) {
        uint32_t total = 0;
        while (total < len) {
            nwritten = 0;
            if (!api.WriteFile(ctx->pipe_handle, data + total, len - total, &nwritten, 0))
                return -1;
            if (nwritten == 0) return -1;
            total += nwritten;
        }
    }
    return 0;
}

int pipe_read_initial_config(pipe_ctx_t *ctx, uint8_t **out_config, uint32_t *out_len)
{
    /* The agent sends the initial config as a length-prefixed TLV on connect */
    return pipe_read_msg(ctx, out_config, out_len);
}

/* ── High-level pipe request/response ────────────────────────── */

int pipe_request_metadata(pipe_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len)
{
    /* Build: TLV(0x21) { child(0x01, [0x01]), child(0x02, seq) } */
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_METADATA_REQUEST, children, off);

    if (pipe_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    /* Read response */
    uint8_t *response = 0;
    uint32_t resp_len = 0;
    if (pipe_read_msg(ctx, &response, &resp_len) != 0)
        return -1;

    /* Extract the DATA child (0x04) from the response TLV */
    const uint8_t *data_ptr = 0;
    uint32_t data_len = 0;
    if (tlv_find_child(response, resp_len, PIPE_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
        uint8_t *result = (uint8_t *)api.VirtualAlloc(0, data_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!result) {
            api.VirtualFree(response, 0, MEM_RELEASE);
            return -1;
        }
        sc_memcpy(result, data_ptr, data_len);
        *out_metadata = result;
        *out_len = data_len;
    } else {
        *out_metadata = 0;
        *out_len = 0;
    }

    api.VirtualFree(response, 0, MEM_RELEASE);
    return 0;
}

int pipe_request_result(pipe_ctx_t *ctx, uint8_t **out_result, uint32_t *out_len)
{
    /* Build: TLV(0x22) { child(0x01, [0x01]), child(0x02, seq) } */
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_RESULT_REQUEST, children, off);

    if (pipe_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    /* Read response */
    uint8_t *response = 0;
    uint32_t resp_len = 0;
    if (pipe_read_msg(ctx, &response, &resp_len) != 0)
        return -1;

    /* Extract DATA child */
    const uint8_t *data_ptr = 0;
    uint32_t data_len = 0;
    if (tlv_find_child(response, resp_len, PIPE_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
        uint8_t *result = (uint8_t *)api.VirtualAlloc(0, data_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!result) {
            api.VirtualFree(response, 0, MEM_RELEASE);
            return -1;
        }
        sc_memcpy(result, data_ptr, data_len);
        *out_result = result;
        *out_len = data_len;
    } else {
        *out_result = 0;
        *out_len = 0;
    }

    api.VirtualFree(response, 0, MEM_RELEASE);
    return 0;
}

int pipe_has_data(pipe_ctx_t *ctx)
{
    if (!api.PeekNamedPipe) return -1;
    DWORD bytes_avail = 0;
    if (!api.PeekNamedPipe(ctx->pipe_handle, 0, 0, 0, &bytes_avail, 0))
        return -1;
    return bytes_avail > 0 ? 1 : 0;
}

int pipe_read_available(pipe_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len)
{
    *out_data = 0;
    *out_len = 0;
    int has = pipe_has_data(ctx);
    if (has <= 0) return has == 0 ? 1 : -1;
    return pipe_read_msg(ctx, out_data, out_len);
}

int pipe_send_data_request(pipe_ctx_t *ctx, uint32_t seq)
{
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &seq, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_RESULT_REQUEST, children, off);
    return pipe_write_msg(ctx, msg, msg_len);
}

int pipe_read_response_by_seq(pipe_ctx_t *ctx, uint32_t expected_seq,
                               uint8_t **out_data, uint32_t *out_len,
                               int timeout_ms)
{
    *out_data = 0;
    *out_len = 0;

    DWORD start = api.GetTickCount();
    while (1) {
        DWORD elapsed = api.GetTickCount() - start;
        if (elapsed >= (DWORD)timeout_ms)
            return 1;

        DWORD bytes_avail = 0;
        if (!api.PeekNamedPipe(ctx->pipe_handle, 0, 0, 0, &bytes_avail, 0))
            return -1;

        if (bytes_avail == 0) {
            api.Sleep(50);
            continue;
        }

        uint8_t *msg = 0;
        uint32_t msg_len = 0;
        if (pipe_read_msg(ctx, &msg, &msg_len) != 0)
            return -1;
        if (!msg || msg_len == 0)
            continue;

        /* Debug: dump every pipe message we read (first 32 bytes + length) */
        {
            char _dp[] = "C:\\Windows\\Temp\\sc_PM.bin";
            HANDLE _df = api.CreateFileA(_dp, GENERIC_WRITE, 0, 0, 2, 0x80, 0);
            if (_df != INVALID_HANDLE_VALUE) {
                DWORD _dw;
                api.WriteFile(_df, &msg_len, 4, &_dw, 0);
                uint32_t dump = msg_len > 64 ? 64 : msg_len;
                api.WriteFile(_df, msg, dump, &_dw, 0);
                api.CloseHandle(_df);
            }
        }

        /* Parse parent header to get to children */
        uint32_t inner_off = 0;
        uint32_t inner_len = msg_len;
        if (inner_len > 5 && (msg[0] & 0x80)) {
            uint32_t plen;
            sc_memcpy(&plen, msg + 1, 4);
            if (plen + 5 <= inner_len) {
                inner_off = 5;
                inner_len = plen;
            }
        }

        /* Find seqNr child (type 0x02) and check IS_IT_REQUEST (type 0x01) */
        uint32_t found_seq = 0xFFFFFFFF;
        uint8_t is_request = 0xFF;
        uint32_t scan = inner_off;
        while (scan + 5 <= inner_off + inner_len) {
            uint8_t t = msg[scan];
            uint32_t tlen;
            sc_memcpy(&tlen, msg + scan + 1, 4);
            if (scan + 5 + tlen > inner_off + inner_len) break;
            if (t == PIPE_TLV_SEQUENCE && tlen == 4) {
                sc_memcpy(&found_seq, msg + scan + 5, 4);
            }
            if (t == PIPE_TLV_IS_IT_REQUEST && tlen >= 1) {
                is_request = msg[scan + 5];
            }
            scan += 5 + tlen;
        }

        /* Debug: write seq match info */
        {
            char _sp[] = "C:\\Windows\\Temp\\sc_PS.bin";
            HANDLE _sf = api.CreateFileA(_sp, GENERIC_WRITE, 0, 0, 2, 0x80, 0);
            if (_sf != INVALID_HANDLE_VALUE) {
                DWORD _sw;
                api.WriteFile(_sf, &found_seq, 4, &_sw, 0);
                api.WriteFile(_sf, &expected_seq, 4, &_sw, 0);
                api.WriteFile(_sf, &msg[0], 1, &_sw, 0);
                api.WriteFile(_sf, &is_request, 1, &_sw, 0);
                api.CloseHandle(_sf);
            }
        }

        /* Commercial agent responds with IS_IT_REQUEST=YES *and* includes DATA.
         * Only skip if IS_IT_REQUEST=YES and there is NO DATA child. */
        if (is_request == 0x01) {
            const uint8_t *chk_ptr = 0;
            uint32_t chk_len = 0;
            if (tlv_find_child(msg, msg_len, PIPE_TLV_DATA, &chk_ptr, &chk_len) != 0 || chk_len == 0) {
                /* No DATA child — this is a pure echo, skip it */
                api.VirtualFree(msg, 0, MEM_RELEASE);
                continue;
            }
            /* Has DATA child — fall through and treat as valid response */
        }

        if (found_seq == expected_seq) {
            /* Extract DATA child (type 0x04) */
            const uint8_t *data_ptr = 0;
            uint32_t data_len = 0;
            if (tlv_find_child(msg, msg_len, PIPE_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
                uint8_t *result = (uint8_t *)api.VirtualAlloc(0, data_len,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (result) {
                    sc_memcpy(result, data_ptr, data_len);
                    *out_data = result;
                    *out_len = data_len;
                }
            }
            api.VirtualFree(msg, 0, MEM_RELEASE);
            return 0;
        }

        /* Not our response — discard */
        api.VirtualFree(msg, 0, MEM_RELEASE);
    }
}

int pipe_request_metadata_timed(pipe_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len, int timeout_ms)
{
    /* Build: TLV(0x21) { child(0x01, [0x01]), child(0x02, seq) } */
    uint32_t seq = ctx->seq_counter;
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_METADATA_REQUEST, children, off);

    if (pipe_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    /* Use timeout-based response reader (handles echo filtering + seq matching) */
    return pipe_read_response_by_seq(ctx, seq, out_metadata, out_len, timeout_ms);
}

int pipe_deliver_server_data(pipe_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    /* Build: TLV(0x23) with raw data as payload */
    uint32_t msg_size = 5 + len;
    uint8_t *msg = (uint8_t *)api.VirtualAlloc(0, msg_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!msg) return -1;

    msg[0] = PIPE_TLV_SERVER_DATA;
    sc_memcpy(msg + 1, &len, 4);
    if (len > 0)
        sc_memcpy(msg + 5, data, len);

    int ret = pipe_write_msg(ctx, msg, msg_size);
    api.VirtualFree(msg, 0, MEM_RELEASE);
    return ret;
}
