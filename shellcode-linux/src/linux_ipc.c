/*
 * POSIX FIFO IPC client for Tuoni DEF agent communication.
 *
 * The DEF agent on Linux creates two FIFOs with mkfifo():
 *   /tmp/<pipeName>   — agent reads from this, shellcode writes to it
 *   /tmp/<pipeName>_  — agent writes to this, shellcode reads from it
 *
 * Message framing: [uint32_t LE length] [data bytes]
 * TLV protocol is identical to Windows named pipe IPC.
 */

#include "linux_ipc.h"

/* ── Inline helpers (no CRT) ─────────────────────────────────────── */

static void ipc_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

static void ipc_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
}

static size_t ipc_strlen(const char *s)
{
    size_t len = 0;
    while (*s++) len++;
    return len;
}

/* ── TLV builder (inline, minimal) ───────────────────────────────── */

static uint32_t tlv_write(uint8_t *buf, uint8_t type, const void *data, uint32_t data_len)
{
    buf[0] = type;
    ipc_memcpy(buf + 1, &data_len, 4);
    if (data && data_len > 0)
        ipc_memcpy(buf + 5, data, data_len);
    return 5 + data_len;
}

static uint32_t tlv_write_parent(uint8_t *buf, uint8_t type,
                                  const uint8_t *children, uint32_t children_len)
{
    buf[0] = type | 0x80;
    ipc_memcpy(buf + 1, &children_len, 4);
    if (children && children_len > 0)
        ipc_memcpy(buf + 5, children, children_len);
    return 5 + children_len;
}

/* ── TLV parser (find child by type) ─────────────────────────────── */

static int tlv_find_child(const uint8_t *data, uint32_t data_len,
                           uint8_t type, const uint8_t **out_data, uint32_t *out_len)
{
    uint32_t offset = 0;
    if (data_len > 5) {
        uint32_t parent_len;
        ipc_memcpy(&parent_len, data + 1, 4);
        if (parent_len + 5 == data_len) {
            data += 5;
            data_len = parent_len;
        }
    }

    while (offset + 5 <= data_len) {
        uint8_t t = data[offset];
        uint32_t len;
        ipc_memcpy(&len, data + offset + 1, 4);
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

/* ── FIFO I/O operations ────────────────────────────────────────── */

static int read_exact(int fd, uint8_t *buf, uint32_t count)
{
    uint32_t total = 0;
    while (total < count) {
        long n = sys_read(fd, buf + total, count - total);
        if (n <= 0) {
            if (n == -4) continue; /* EINTR */
            return -1;
        }
        total += (uint32_t)n;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, uint32_t count)
{
    uint32_t total = 0;
    while (total < count) {
        long n = sys_write(fd, buf + total, count - total);
        if (n <= 0) {
            if (n == -4) continue; /* EINTR */
            return -1;
        }
        total += (uint32_t)n;
    }
    return 0;
}

/* ── Initialize from inherited file descriptors ────────────────── */

void ipc_init_from_fds(ipc_ctx_t *ctx, int write_fd, int read_fd)
{
    ipc_memset(ctx, 0, sizeof(*ctx));
    ctx->write_fd = write_fd;  /* fd 3 — shellcode writes to DEF agent */
    ctx->read_fd  = read_fd;   /* fd 4 — shellcode reads from DEF agent */
    ctx->seq_counter = 0;
}

/* ── FIFO connection ────────────────────────────────────────────── */

int ipc_connect(ipc_ctx_t *ctx, const char *pipe_path, int timeout_ms)
{
    ipc_memset(ctx, 0, sizeof(*ctx));
    ctx->read_fd = -1;
    ctx->write_fd = -1;

    /*
     * The DEF agent passes the full FIFO base path (e.g. "/tmp/J3sMu0ctM07").
     * Two FIFOs exist:
     *   <pipe_path>    — DEF writes, we read  (O_RDONLY)
     *   <pipe_path>_   — DEF reads, we write  (O_WRONLY)
     *
     * Confirmed by strace: DEF agent polls underscore FIFO (fd 4) for POLLIN,
     * waiting for data FROM the shellcode. DEF agent writes config to base FIFO.
     */
    size_t path_len = ipc_strlen(pipe_path);

    /* Read FIFO path: <pipe_path> (base — DEF agent writes here) */
    if (path_len >= sizeof(ctx->fifo_path_r))
        return -1;
    ipc_memcpy(ctx->fifo_path_r, pipe_path, path_len);
    ctx->fifo_path_r[path_len] = '\0';

    /* Write FIFO path: <pipe_path>_ (underscore — DEF agent reads here) */
    if (path_len + 1 >= sizeof(ctx->fifo_path_w))
        return -1;
    ipc_memcpy(ctx->fifo_path_w, pipe_path, path_len);
    ctx->fifo_path_w[path_len] = '_';
    ctx->fifo_path_w[path_len + 1] = '\0';

    int attempts = timeout_ms / 500;
    if (attempts < 1) attempts = 1;
    if (attempts > 20) attempts = 20;

    for (int i = 0; i < attempts; i++) {
        /*
         * Open write FIFO first (underscore, O_WRONLY).
         * Then open read FIFO (base, O_RDONLY) to receive config/responses.
         * Both opens succeed immediately since DEF agent has them open O_RDWR.
         */
        int wfd = sys_open(ctx->fifo_path_w, O_WRONLY, 0);
        if (wfd < 0) {
            sys_sleep_ms(500);
            continue;
        }

        int rfd = sys_open(ctx->fifo_path_r, O_RDONLY, 0);
        if (rfd < 0) {
            sys_close(wfd);
            sys_sleep_ms(500);
            continue;
        }

        ctx->write_fd = wfd;
        ctx->read_fd = rfd;
        return 0;
    }

    return -1;
}

void ipc_close(ipc_ctx_t *ctx)
{
    if (ctx->write_fd >= 0) {
        sys_close(ctx->write_fd);
        ctx->write_fd = -1;
    }
    if (ctx->read_fd >= 0) {
        sys_close(ctx->read_fd);
        ctx->read_fd = -1;
    }
}

int ipc_read_msg(ipc_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len)
{
    uint32_t msg_len = 0;
    if (read_exact(ctx->read_fd, (uint8_t *)&msg_len, 4) != 0)
        return -1;

    if (msg_len == 0) {
        *out_data = 0;
        *out_len = 0;
        return 0;
    }

    if (msg_len > 10 * 1024 * 1024)
        return -1;

    uint8_t *buf = (uint8_t *)sys_mmap(0, msg_len, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((long)buf < 0) return -1;

    if (read_exact(ctx->read_fd, buf, msg_len) != 0) {
        sys_munmap(buf, msg_len);
        return -1;
    }

    *out_data = buf;
    *out_len = msg_len;
    return 0;
}

int ipc_write_msg(ipc_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    if (write_all(ctx->write_fd, (const uint8_t *)&len, 4) != 0)
        return -1;
    if (len > 0) {
        if (write_all(ctx->write_fd, data, len) != 0)
            return -1;
    }
    return 0;
}

int ipc_read_initial_config(ipc_ctx_t *ctx, uint8_t **out_config, uint32_t *out_len)
{
    /*
     * On Linux FIFOs the DEF agent waits for us to send a config request
     * before it responds with the listener configuration. This differs from
     * the Windows named pipe protocol where config is sent unsolicited.
     *
     * Send a LISTENER_CONF request (0x20, is_request=1) and read the response.
     */
    uint8_t children[32];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, IPC_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, IPC_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[64];
    uint32_t msg_len = tlv_write_parent(msg, IPC_TLV_LISTENER_CONF, children, off);

    if (ipc_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    return ipc_read_msg(ctx, out_config, out_len);
}

/* ── High-level IPC request/response ─────────────────────────────── */

int ipc_request_metadata(ipc_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len)
{
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, IPC_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, IPC_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, IPC_TLV_METADATA_REQUEST, children, off);

    if (ipc_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    /* Poll with timeout — avoid blocking indefinitely */
    struct pollfd pfd;
    pfd.fd = ctx->read_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int poll_ret = sys_poll(&pfd, 1, 10000);
    if (poll_ret <= 0) {
        *out_metadata = 0;
        *out_len = 0;
        return 0;
    }

    uint8_t *response = 0;
    uint32_t resp_len = 0;
    if (ipc_read_msg(ctx, &response, &resp_len) != 0)
        return -1;

    const uint8_t *data_ptr = 0;
    uint32_t data_len = 0;
    if (tlv_find_child(response, resp_len, IPC_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
        uint8_t *result = (uint8_t *)sys_mmap(0, data_len, PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((long)result < 0) {
            sys_munmap(response, resp_len);
            return -1;
        }
        ipc_memcpy(result, data_ptr, data_len);
        *out_metadata = result;
        *out_len = data_len;
    } else {
        *out_metadata = 0;
        *out_len = 0;
    }

    sys_munmap(response, resp_len);
    return 0;
}

int ipc_request_result(ipc_ctx_t *ctx, uint8_t **out_result, uint32_t *out_len)
{
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, IPC_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, IPC_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, IPC_TLV_RESULT_REQUEST, children, off);

    if (ipc_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    /* Poll with timeout — DEF agent may not respond if no results available */
    struct pollfd pfd;
    pfd.fd = ctx->read_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int poll_ret = sys_poll(&pfd, 1, 3000);
    if (poll_ret <= 0) {
        *out_result = 0;
        *out_len = 0;
        return 0;
    }

    uint8_t *response = 0;
    uint32_t resp_len = 0;
    if (ipc_read_msg(ctx, &response, &resp_len) != 0)
        return -1;

    const uint8_t *data_ptr = 0;
    uint32_t data_len = 0;
    if (tlv_find_child(response, resp_len, IPC_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
        uint8_t *result = (uint8_t *)sys_mmap(0, data_len, PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((long)result < 0) {
            sys_munmap(response, resp_len);
            return -1;
        }
        ipc_memcpy(result, data_ptr, data_len);
        *out_result = result;
        *out_len = data_len;
    } else {
        *out_result = 0;
        *out_len = 0;
    }

    sys_munmap(response, resp_len);
    return 0;
}

int ipc_request_metadata_timed(ipc_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len, int timeout_ms)
{
    uint32_t seq = ctx->seq_counter;
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, IPC_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, IPC_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, IPC_TLV_METADATA_REQUEST, children, off);

    if (ipc_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    /* Poll with timeout, filtering echo responses by sequence number */
    int elapsed = 0;
    while (elapsed < timeout_ms) {
        struct pollfd pfd;
        pfd.fd = ctx->read_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int remaining = timeout_ms - elapsed;
        int poll_ret = sys_poll(&pfd, 1, remaining < 500 ? remaining : 500);
        if (poll_ret < 0) return -1;

        if (poll_ret == 0) {
            elapsed += 500;
            continue;
        }

        uint8_t *response = 0;
        uint32_t resp_len = 0;
        if (ipc_read_msg(ctx, &response, &resp_len) != 0)
            return -1;
        if (!response || resp_len == 0)
            continue;

        /* Parse parent TLV to find seq and is_request children */
        uint32_t inner_off = 0;
        uint32_t inner_len = resp_len;
        if (inner_len > 5 && (response[0] & 0x80)) {
            uint32_t plen;
            ipc_memcpy(&plen, response + 1, 4);
            if (plen + 5 <= inner_len) {
                inner_off = 5;
                inner_len = plen;
            }
        }

        uint32_t found_seq = 0xFFFFFFFF;
        uint8_t is_request = 0xFF;
        uint32_t scan = inner_off;
        while (scan + 5 <= inner_off + inner_len) {
            uint8_t t = response[scan];
            uint32_t tlen;
            ipc_memcpy(&tlen, response + scan + 1, 4);
            if (scan + 5 + tlen > inner_off + inner_len) break;
            if (t == IPC_TLV_SEQUENCE && tlen == 4)
                ipc_memcpy(&found_seq, response + scan + 5, 4);
            if (t == IPC_TLV_IS_IT_REQUEST && tlen >= 1)
                is_request = response[scan + 5];
            scan += 5 + tlen;
        }

        /* Skip echo responses (is_request=1 with no DATA) */
        if (is_request == 0x01) {
            const uint8_t *chk_ptr = 0;
            uint32_t chk_len = 0;
            if (tlv_find_child(response, resp_len, IPC_TLV_DATA, &chk_ptr, &chk_len) != 0 || chk_len == 0) {
                sys_munmap(response, resp_len);
                elapsed += 50;
                continue;
            }
        }

        if (found_seq == seq) {
            const uint8_t *data_ptr = 0;
            uint32_t data_len = 0;
            if (tlv_find_child(response, resp_len, IPC_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
                uint8_t *result = (uint8_t *)sys_mmap(0, data_len, PROT_READ | PROT_WRITE,
                                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if ((long)result >= 0) {
                    ipc_memcpy(result, data_ptr, data_len);
                    *out_metadata = result;
                    *out_len = data_len;
                }
            } else {
                *out_metadata = 0;
                *out_len = 0;
            }
            sys_munmap(response, resp_len);
            return 0;
        }

        sys_munmap(response, resp_len);
        elapsed += 50;
    }

    *out_metadata = 0;
    *out_len = 0;
    return 1; /* Timeout */
}

int ipc_deliver_server_data(ipc_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    /*
     * Deliver server command to the DEF agent using a structured parent TLV.
     * Must match the Mac shellcode's build_ipc_msg() format exactly:
     *
     * Format: parent 0xA3 (SERVER_DATA) {
     *           child 0x02 (SEQUENCE) = seq_counter,
     *           child 0x04 (DATA)     = command_bytes
     *         }
     *
     * The SEQUENCE child is required — the DEF agent uses it to correlate
     * the command delivery with subsequent result responses.
     */

    /* Children size: SEQUENCE child (9) + DATA child (5 + len) */
    uint32_t seq_child_size = 5 + 4;          /* type(1) + len(4) + uint32(4) */
    uint32_t data_child_size = 5 + len;        /* type(1) + len(4) + data */
    uint32_t children_size = seq_child_size + data_child_size;
    uint32_t msg_size = 5 + children_size;     /* parent header + children */

    uint8_t *msg = (uint8_t *)sys_mmap(0, msg_size < 256 ? 256 : msg_size,
                                        PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((long)msg < 0) return -1;

    /* Parent TLV header: 0xA3 */
    msg[0] = IPC_TLV_SERVER_DATA | 0x80;
    ipc_memcpy(msg + 1, &children_size, 4);

    /* Child 1: SEQUENCE (0x02) = seq_counter */
    uint32_t off = 5;
    msg[off] = IPC_TLV_SEQUENCE;
    { uint32_t slen = 4; ipc_memcpy(msg + off + 1, &slen, 4); }
    ipc_memcpy(msg + off + 5, &ctx->seq_counter, 4);
    off += 9;

    /* Child 2: DATA (0x04) = command payload */
    msg[off] = IPC_TLV_DATA;
    ipc_memcpy(msg + off + 1, &len, 4);
    if (len > 0)
        ipc_memcpy(msg + off + 5, data, len);

    int ret = ipc_write_msg(ctx, msg, msg_size);
    sys_munmap(msg, msg_size < 256 ? 256 : msg_size);
    ctx->seq_counter++;
    return ret;
}

int ipc_has_data(ipc_ctx_t *ctx)
{
    struct pollfd pfd;
    pfd.fd = ctx->read_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int ret = sys_poll(&pfd, 1, 0);
    if (ret < 0) return -1;
    return ret > 0 ? 1 : 0;
}
