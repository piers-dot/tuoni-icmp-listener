/*
 * Unix domain socket IPC client for Tuoni DEF agent communication (BSD).
 *
 * Identical protocol to Linux version, but uses BSD-style sockaddr_un
 * which has a leading sun_len byte.
 */

#include "bsd_ipc.h"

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

/* ── Socket operations ───────────────────────────────────────────── */

static int read_exact(int fd, uint8_t *buf, uint32_t count)
{
    uint32_t total = 0;
    while (total < count) {
        long n = sys_read(fd, buf + total, count - total);
        if (n <= 0) {
            if (n == -4) continue;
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
            if (n == -4) continue;
            return -1;
        }
        total += (uint32_t)n;
    }
    return 0;
}

int ipc_connect(ipc_ctx_t *ctx, const char *pipe_name, int timeout_ms)
{
    ipc_memset(ctx, 0, sizeof(*ctx));
    ctx->sock_fd = -1;

    const char prefix[] = "/tmp/CoreFxPipe_";
    size_t prefix_len = sizeof(prefix) - 1;
    size_t name_len = ipc_strlen(pipe_name);

    if (prefix_len + name_len >= sizeof(ctx->sock_path))
        return -1;

    ipc_memcpy(ctx->sock_path, prefix, prefix_len);
    ipc_memcpy(ctx->sock_path + prefix_len, pipe_name, name_len);
    ctx->sock_path[prefix_len + name_len] = '\0';

    int attempts = timeout_ms / 500;
    if (attempts < 1) attempts = 1;
    if (attempts > 20) attempts = 20;

    size_t path_total = prefix_len + name_len;

    for (int i = 0; i < attempts; i++) {
        int fd = sys_socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;

        struct sockaddr_un addr;
        ipc_memset(&addr, 0, sizeof(addr));
        addr.sun_len = (uint8_t)(2 + path_total + 1);
        addr.sun_family = AF_UNIX;
        ipc_memcpy(addr.sun_path, ctx->sock_path, path_total + 1);

        if (sys_connect(fd, &addr, addr.sun_len) == 0) {
            ctx->sock_fd = fd;
            return 0;
        }
        sys_close(fd);

        if (pipe_name[0] == '/') {
            fd = sys_socket(AF_UNIX, SOCK_STREAM, 0);
            if (fd < 0) return -1;

            ipc_memset(&addr, 0, sizeof(addr));
            size_t cplen = name_len < 103 ? name_len : 103;
            addr.sun_len = (uint8_t)(2 + cplen + 1);
            addr.sun_family = AF_UNIX;
            ipc_memcpy(addr.sun_path, pipe_name, cplen);
            addr.sun_path[cplen] = '\0';

            if (sys_connect(fd, &addr, addr.sun_len) == 0) {
                ipc_memcpy(ctx->sock_path, pipe_name, cplen + 1);
                ctx->sock_fd = fd;
                return 0;
            }
            sys_close(fd);
        }

        sys_sleep_ms(500);
    }

    return -1;
}

void ipc_close(ipc_ctx_t *ctx)
{
    if (ctx->sock_fd >= 0) {
        sys_close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }
}

int ipc_read_msg(ipc_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len)
{
    uint32_t msg_len = 0;
    if (read_exact(ctx->sock_fd, (uint8_t *)&msg_len, 4) != 0)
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

    if (read_exact(ctx->sock_fd, buf, msg_len) != 0) {
        sys_munmap(buf, msg_len);
        return -1;
    }

    *out_data = buf;
    *out_len = msg_len;
    return 0;
}

int ipc_write_msg(ipc_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    if (write_all(ctx->sock_fd, (const uint8_t *)&len, 4) != 0)
        return -1;
    if (len > 0) {
        if (write_all(ctx->sock_fd, data, len) != 0)
            return -1;
    }
    return 0;
}

int ipc_read_initial_config(ipc_ctx_t *ctx, uint8_t **out_config, uint32_t *out_len)
{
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

    int elapsed = 0;
    while (elapsed < timeout_ms) {
        struct pollfd pfd;
        pfd.fd = ctx->sock_fd;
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
    return 1;
}

int ipc_deliver_server_data(ipc_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    /*
     * Match the Mac shellcode's build_ipc_msg() format:
     * Parent 0xA3 (SERVER_DATA) {
     *   child 0x02 (SEQUENCE) = seq_counter,
     *   child 0x04 (DATA)     = command_bytes
     * }
     */
    uint32_t seq_child_size = 5 + 4;
    uint32_t data_child_size = 5 + len;
    uint32_t children_size = seq_child_size + data_child_size;
    uint32_t msg_size = 5 + children_size;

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
    pfd.fd = ctx->sock_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int ret = sys_poll(&pfd, 1, 0);
    if (ret < 0) return -1;
    return ret > 0 ? 1 : 0;
}
