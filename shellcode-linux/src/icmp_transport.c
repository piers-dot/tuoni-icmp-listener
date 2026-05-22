/*
 * ICMP transport for Linux.
 *
 * Tries SOCK_DGRAM first (unprivileged "ping sockets"), falls back to
 * SOCK_RAW (root / CAP_NET_RAW).  SOCK_RAW receive prepends the IP
 * header; SOCK_DGRAM delivers ICMP data directly — the receive path
 * conditionally skips the IP header based on which socket type opened.
 */

#include "icmp_transport.h"

static void icmp_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
}

static void icmp_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
}

static uint16_t htons_sc(uint16_t v)
{
    return (v >> 8) | (v << 8);
}

/* Internet checksum (RFC 1071) */
static uint16_t icmp_checksum(const void *data, size_t len)
{
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1)
        sum += *(const uint8_t *)p;

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (uint16_t)~sum;
}

int icmp_transport_init(icmp_transport_t *ctx, const char *server_ip)
{
    icmp_memset(ctx, 0, sizeof(*ctx));
    ctx->sock_fd = -1;

    ctx->dest_addr = sys_parse_ipv4(server_ip);
    if (ctx->dest_addr == 0)
        return -1;

    /* Try unprivileged SOCK_DGRAM first, fall back to SOCK_RAW */
    ctx->sock_fd = sys_socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (ctx->sock_fd >= 0) {
        ctx->is_dgram = 1;
    } else {
        ctx->sock_fd = sys_socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (ctx->sock_fd < 0)
            return -1;
        ctx->is_dgram = 0;
    }

    /* Set unique ICMP identifier from our PID */
    ctx->icmp_id = (uint16_t)(sys_getpid() & 0xFFFF);
    ctx->icmp_seq = 0;

    return 0;
}

void icmp_transport_close(icmp_transport_t *ctx)
{
    if (ctx->sock_fd >= 0) {
        sys_close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }
}

int icmp_transport_exchange(icmp_transport_t *ctx,
                            const uint8_t *send_data, uint16_t send_len,
                            uint8_t *reply_data, uint16_t *reply_len,
                            uint32_t timeout_ms)
{
    /* Build ICMP echo request: [header:8] [data:N] */
    uint16_t pkt_len = sizeof(icmp_header_t) + send_len;
    uint8_t pkt_buf[1500];
    if (pkt_len > sizeof(pkt_buf))
        return -1;

    icmp_header_t *hdr = (icmp_header_t *)pkt_buf;
    hdr->type = ICMP_ECHO_REQUEST;
    hdr->code = 0;
    hdr->checksum = 0;
    hdr->id = ctx->icmp_id;
    hdr->seq = htons_sc(ctx->icmp_seq);

    if (send_len > 0)
        icmp_memcpy(pkt_buf + sizeof(icmp_header_t), send_data, send_len);

    hdr->checksum = icmp_checksum(pkt_buf, pkt_len);

    ctx->icmp_seq++;

    /* Send */
    struct sockaddr_in dest;
    icmp_memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_addr = ctx->dest_addr;

    long sent = sys_sendto(ctx->sock_fd, pkt_buf, pkt_len, 0,
                           &dest, sizeof(dest));
    if (sent < 0)
        return -1;

    /* Receive with timeout — filter for our echo reply */
    uint32_t elapsed = 0;
    uint16_t expected_seq = hdr->seq;

    while (elapsed < timeout_ms) {
        struct pollfd pfd;
        pfd.fd = ctx->sock_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int remaining = (int)(timeout_ms - elapsed);
        if (remaining <= 0) break;

        int poll_ret = sys_poll(&pfd, 1, remaining);
        if (poll_ret < 0) {
            if (poll_ret == -4) continue; /* EINTR */
            return -1;
        }
        if (poll_ret == 0)
            break; /* Timeout */

        struct sockaddr_in src;
        uint32_t src_len = sizeof(src);
        long n = sys_recvfrom(ctx->sock_fd, ctx->recv_buf, sizeof(ctx->recv_buf),
                              0, &src, &src_len);
        if (n <= 0) continue;

        /* SOCK_RAW: recv includes IP header — skip it.
         * SOCK_DGRAM: recv starts at ICMP header directly. */
        int ip_hdr_len = 0;
        if (!ctx->is_dgram) {
            ip_hdr_len = (ctx->recv_buf[0] & 0x0F) * 4;
            if (ip_hdr_len < 20 || ip_hdr_len + (int)sizeof(icmp_header_t) > n)
                continue;
        }

        icmp_header_t *reply_hdr = (icmp_header_t *)(ctx->recv_buf + ip_hdr_len);
        int icmp_total = (int)n - ip_hdr_len;

        /* Filter: must be echo reply, matching our ID and seq.
         * SOCK_DGRAM: kernel assigns its own ICMP ID and filters replies
         * for us, so skip the ID check — only match type and seq. */
        if (reply_hdr->type != ICMP_ECHO_REPLY)
            continue;
        if (!ctx->is_dgram && reply_hdr->id != ctx->icmp_id)
            continue;
        if (reply_hdr->seq != expected_seq)
            continue;

        /* Extract payload (after ICMP header) */
        int data_offset = (int)sizeof(icmp_header_t);
        int data_len = icmp_total - data_offset;
        if (data_len < 0) data_len = 0;
        if (data_len > 1400) data_len = 1400;

        /* SOCK_DGRAM: kernel auto-replies echo our sent data back.
         * Discard replies whose payload matches what we sent — those
         * are kernel echo-backs, not C2 responses. */
        if (ctx->is_dgram && data_len == (int)send_len && send_len > 0) {
            const uint8_t *reply_payload = (const uint8_t *)reply_hdr + data_offset;
            int same = 1;
            for (int i = 0; i < data_len; i++) {
                if (reply_payload[i] != send_data[i]) { same = 0; break; }
            }
            if (same) continue; /* Skip kernel echo-back */
        }

        if (data_len > 0)
            icmp_memcpy(reply_data, (uint8_t *)reply_hdr + data_offset, data_len);
        *reply_len = (uint16_t)data_len;
        return 0;
    }

    return -1; /* Timeout */
}
