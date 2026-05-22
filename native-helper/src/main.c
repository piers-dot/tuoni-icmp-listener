/*
 * Native ICMP Listener Helper
 *
 * Runs as a subprocess of the Java Tuoni plugin. Handles raw ICMP socket
 * operations and communicates with the Java plugin via stdin/stdout using
 * newline-delimited JSON messages.
 *
 * Protocol:
 *   Java → Native:  {"action":"send","session_id":"...","icmp_id":N,"dest_ip":"...","data":"<base64>"}
 *   Native → Java:  {"event":"packet","src_ip":"...","icmp_id":N,"icmp_seq":N,"data":"<base64>"}
 *   Native → Java:  {"event":"error","message":"..."}
 *   Java → Native:  {"action":"stop"}
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <errno.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET raw_socket_t;
#define INVALID_RAW_SOCKET INVALID_SOCKET
#else
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
typedef int raw_socket_t;
#define INVALID_RAW_SOCKET -1
#endif

/* ── Base64 encode/decode ──────────────────────────────────────── */

static const char b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void base64_encode(const uint8_t *in, size_t in_len, char *out, size_t *out_len)
{
    size_t i, j = 0;
    for (i = 0; i + 2 < in_len; i += 3) {
        out[j++] = b64_table[(in[i] >> 2) & 0x3F];
        out[j++] = b64_table[((in[i] & 0x3) << 4) | ((in[i+1] >> 4) & 0xF)];
        out[j++] = b64_table[((in[i+1] & 0xF) << 2) | ((in[i+2] >> 6) & 0x3)];
        out[j++] = b64_table[in[i+2] & 0x3F];
    }
    if (i < in_len) {
        out[j++] = b64_table[(in[i] >> 2) & 0x3F];
        if (i + 1 < in_len) {
            out[j++] = b64_table[((in[i] & 0x3) << 4) | ((in[i+1] >> 4) & 0xF)];
            out[j++] = b64_table[((in[i+1] & 0xF) << 2)];
        } else {
            out[j++] = b64_table[(in[i] & 0x3) << 4];
            out[j++] = '=';
        }
        out[j++] = '=';
    }
    out[j] = '\0';
    *out_len = j;
}

static int b64_decode_char(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t base64_decode(const char *in, size_t in_len, uint8_t *out)
{
    size_t i, j = 0;
    for (i = 0; i + 3 < in_len; i += 4) {
        int a = b64_decode_char(in[i]);
        int b = b64_decode_char(in[i+1]);
        int c = b64_decode_char(in[i+2]);
        int d = b64_decode_char(in[i+3]);
        if (a < 0 || b < 0) break;
        out[j++] = (uint8_t)((a << 2) | (b >> 4));
        if (c >= 0) out[j++] = (uint8_t)(((b & 0xF) << 4) | (c >> 2));
        if (d >= 0) out[j++] = (uint8_t)(((c & 0x3) << 6) | d);
    }
    return j;
}

/* ── Minimal JSON helpers (no external dependency) ─────────────── */

static const char *json_find_string(const char *json, const char *key, char *out, size_t out_len)
{
    char search[256];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char *pos = strstr(json, search);
    if (!pos) return NULL;
    pos += strlen(search);
    while (*pos && (*pos == ' ' || *pos == ':' || *pos == '\t')) pos++;
    if (*pos != '"') return NULL;
    pos++;
    size_t i = 0;
    while (*pos && *pos != '"' && i < out_len - 1) {
        out[i++] = *pos++;
    }
    out[i] = '\0';
    return out;
}

static int json_find_int(const char *json, const char *key)
{
    char search[256];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char *pos = strstr(json, search);
    if (!pos) return -1;
    pos += strlen(search);
    while (*pos && (*pos == ' ' || *pos == ':' || *pos == '\t')) pos++;
    return atoi(pos);
}

/* ── ICMP Checksum ─────────────────────────────────────────────── */

static uint16_t icmp_checksum(const void *data, size_t len)
{
    const uint16_t *ptr = (const uint16_t *)data;
    uint32_t sum = 0;
    while (len > 1) { sum += *ptr++; len -= 2; }
    if (len == 1) sum += *(const uint8_t *)ptr;
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

/* ── Globals ───────────────────────────────────────────────────── */

static volatile int g_running = 1;
static raw_socket_t g_recv_sock  = INVALID_RAW_SOCKET;
static raw_socket_t g_recv_sock6 = INVALID_RAW_SOCKET;

static void signal_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

/* ── Detect address family ────────────────────────────────────── */

static int detect_family(const char *addr)
{
    struct in_addr  a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, addr, &a4) == 1)  return AF_INET;
    if (inet_pton(AF_INET6, addr, &a6) == 1) return AF_INET6;
    return -1;
}

/* ── Send ICMP Echo Reply (v4 or v6) ──────────────────────────── */

static int send_icmp_reply(const char *dest_ip, uint16_t pkt_id, uint16_t pkt_seq,
                           const uint8_t *data, uint16_t data_len)
{
    int family = detect_family(dest_ip);
    if (family < 0) return -1;

    size_t pkt_len = 8 + data_len;
    uint8_t *pkt = (uint8_t *)calloc(1, pkt_len);
    if (!pkt) return -1;

    if (family == AF_INET) {
        raw_socket_t fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (fd == INVALID_RAW_SOCKET) { free(pkt); return -1; }

        struct sockaddr_in dest;
        memset(&dest, 0, sizeof(dest));
        dest.sin_family = AF_INET;
        inet_pton(AF_INET, dest_ip, &dest.sin_addr);

        pkt[0] = 0;  /* Type: Echo Reply */
        pkt[1] = 0;
        pkt[4] = (uint8_t)(pkt_id >> 8);
        pkt[5] = (uint8_t)(pkt_id & 0xFF);
        pkt[6] = (uint8_t)(pkt_seq >> 8);
        pkt[7] = (uint8_t)(pkt_seq & 0xFF);
        if (data && data_len > 0)
            memcpy(pkt + 8, data, data_len);

        uint16_t cksum = icmp_checksum(pkt, pkt_len);
        pkt[2] = (uint8_t)(cksum & 0xFF);
        pkt[3] = (uint8_t)(cksum >> 8);

        ssize_t sent = sendto(fd, pkt, pkt_len, 0,
                              (struct sockaddr *)&dest, sizeof(dest));
        free(pkt);
#if defined(_WIN32)
        closesocket(fd);
#else
        close(fd);
#endif
        return (sent == (ssize_t)pkt_len) ? 0 : -1;
    } else {
        raw_socket_t fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
        if (fd == INVALID_RAW_SOCKET) { free(pkt); return -1; }

        struct sockaddr_in6 dest;
        memset(&dest, 0, sizeof(dest));
        dest.sin6_family = AF_INET6;
        inet_pton(AF_INET6, dest_ip, &dest.sin6_addr);

        pkt[0] = 129; /* Type: ICMPv6 Echo Reply */
        pkt[1] = 0;
        pkt[2] = 0;   /* Checksum — kernel computes for ICMPv6 raw sockets */
        pkt[3] = 0;
        pkt[4] = (uint8_t)(pkt_id >> 8);
        pkt[5] = (uint8_t)(pkt_id & 0xFF);
        pkt[6] = (uint8_t)(pkt_seq >> 8);
        pkt[7] = (uint8_t)(pkt_seq & 0xFF);
        if (data && data_len > 0)
            memcpy(pkt + 8, data, data_len);

        ssize_t sent = sendto(fd, pkt, pkt_len, 0,
                              (struct sockaddr *)&dest, sizeof(dest));
        free(pkt);
#if defined(_WIN32)
        closesocket(fd);
#else
        close(fd);
#endif
        return (sent == (ssize_t)pkt_len) ? 0 : -1;
    }
}

/* ── Handle incoming ICMPv4 packet ─────────────────────────────── */

static void handle_icmp_packet(void)
{
    uint8_t buf[4096];
    char b64_buf[8192];

    struct sockaddr_in src_addr;
    socklen_t addr_len = sizeof(src_addr);
    ssize_t n = recvfrom(g_recv_sock, buf, sizeof(buf), 0,
                         (struct sockaddr *)&src_addr, &addr_len);
    if (n <= 0) return;

#if defined(__linux__)
    int ip_hdr_len = (buf[0] & 0x0F) * 4;
#else
    struct ip *iph = (struct ip *)buf;
    int ip_hdr_len = iph->ip_hl * 4;
#endif

    if (n < ip_hdr_len + 8) return;

    uint8_t icmp_type = buf[ip_hdr_len];
    if (icmp_type != 8) return;  /* Only Echo Request */

    uint16_t pkt_id  = (buf[ip_hdr_len + 4] << 8) | buf[ip_hdr_len + 5];
    uint16_t pkt_seq = (buf[ip_hdr_len + 6] << 8) | buf[ip_hdr_len + 7];

    int payload_offset = ip_hdr_len + 8;
    int payload_len = (int)n - payload_offset;
    if (payload_len < 0) payload_len = 0;

    char src_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET, &src_addr.sin_addr, src_ip, sizeof(src_ip));

    size_t b64_len = 0;
    if (payload_len > 0)
        base64_encode(buf + payload_offset, (size_t)payload_len, b64_buf, &b64_len);
    else
        b64_buf[0] = '\0';

    fprintf(stdout, "{\"event\":\"packet\",\"src_ip\":\"%s\","
            "\"pkt_id\":%u,\"pkt_seq\":%u,\"data\":\"%s\"}\n",
            src_ip, pkt_id, pkt_seq, b64_buf);
    fflush(stdout);
}

/* ── Handle incoming ICMPv6 packet ────────────────────────────── */

static void handle_icmpv6_packet(void)
{
    uint8_t buf[4096];
    char b64_buf[8192];

    struct sockaddr_in6 src_addr;
    socklen_t addr_len = sizeof(src_addr);
    ssize_t n = recvfrom(g_recv_sock6, buf, sizeof(buf), 0,
                         (struct sockaddr *)&src_addr, &addr_len);
    if (n <= 0) return;

    /* ICMPv6 raw sockets do not include the IPv6 header */
    if (n < 8) return;

    uint8_t icmp6_type = buf[0];
    if (icmp6_type != 128) return;  /* Only Echo Request (128) */

    uint16_t pkt_id  = (buf[4] << 8) | buf[5];
    uint16_t pkt_seq = (buf[6] << 8) | buf[7];

    int payload_len = (int)n - 8;
    if (payload_len < 0) payload_len = 0;

    char src_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &src_addr.sin6_addr, src_ip, sizeof(src_ip));

    size_t b64_len = 0;
    if (payload_len > 0)
        base64_encode(buf + 8, (size_t)payload_len, b64_buf, &b64_len);
    else
        b64_buf[0] = '\0';

    fprintf(stdout, "{\"event\":\"packet\",\"src_ip\":\"%s\","
            "\"pkt_id\":%u,\"pkt_seq\":%u,\"data\":\"%s\"}\n",
            src_ip, pkt_id, pkt_seq, b64_buf);
    fflush(stdout);
}

/* ── Stdin command reader ──────────────────────────────────────── */

static void process_command(const char *line)
{
    char action[64] = {0};
    json_find_string(line, "action", action, sizeof(action));

    if (strcmp(action, "stop") == 0) {
        g_running = 0;
        return;
    }

    if (strcmp(action, "send") == 0) {
        char dest_ip[64] = {0};
        char data_b64[8192] = {0};
        json_find_string(line, "dest_ip", dest_ip, sizeof(dest_ip));
        json_find_string(line, "data", data_b64, sizeof(data_b64));
        int pkt_id = json_find_int(line, "icmp_id");
        int pkt_seq = json_find_int(line, "icmp_seq");

        uint8_t data[4096];
        size_t data_len = 0;
        if (data_b64[0])
            data_len = base64_decode(data_b64, strlen(data_b64), data);

        if (send_icmp_reply(dest_ip, (uint16_t)pkt_id, (uint16_t)pkt_seq,
                            data, (uint16_t)data_len) != 0) {
            fprintf(stdout, "{\"event\":\"error\",\"message\":\"send failed\"}\n");
            fflush(stdout);
        }
    }
}

/* ── Main: single-threaded multiplexed I/O ────────────────────── */

int main(int argc, char *argv[])
{
    (void)argc; (void)argv;

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
#if !defined(_WIN32)
    signal(SIGPIPE, SIG_IGN);
#endif

#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#else
    /* Disable kernel ICMP echo replies — the listener sends its own. */
    FILE *sysctl_f = fopen("/proc/sys/net/ipv4/icmp_echo_ignore_all", "w");
    if (sysctl_f) {
        fprintf(sysctl_f, "1");
        fclose(sysctl_f);
    }
    FILE *sysctl6_f = fopen("/proc/sys/net/ipv6/icmp/echo_ignore_all", "w");
    if (sysctl6_f) {
        fprintf(sysctl6_f, "1");
        fclose(sysctl6_f);
    }
#endif

    /* Open raw ICMPv4 socket */
    g_recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (g_recv_sock == INVALID_RAW_SOCKET) {
        fprintf(stderr, "Failed to open raw ICMPv4 socket (need root/admin)\n");
        return 1;
    }

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind(g_recv_sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr));

    /* Open raw ICMPv6 socket */
    g_recv_sock6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (g_recv_sock6 == INVALID_RAW_SOCKET) {
        fprintf(stderr, "Warning: Failed to open ICMPv6 socket (IPv6 disabled?)\n");
    } else {
        struct sockaddr_in6 bind_addr6;
        memset(&bind_addr6, 0, sizeof(bind_addr6));
        bind_addr6.sin6_family = AF_INET6;
        bind_addr6.sin6_addr = in6addr_any;
        bind(g_recv_sock6, (struct sockaddr *)&bind_addr6, sizeof(bind_addr6));

        /* Filter to only receive ICMPv6 Echo Requests */
        struct icmp6_filter filt;
        ICMP6_FILTER_SETBLOCKALL(&filt);
        ICMP6_FILTER_SETPASS(ICMP6_ECHO_REQUEST, &filt);
        setsockopt(g_recv_sock6, IPPROTO_ICMPV6, ICMP6_FILTER,
                   &filt, sizeof(filt));
    }

    /* Set stdin to non-blocking */
    int stdin_fd = fileno(stdin);
    int flags = fcntl(stdin_fd, F_GETFL, 0);
    fcntl(stdin_fd, F_SETFL, flags | O_NONBLOCK);

    fprintf(stdout, "{\"event\":\"started\"}\n");
    fflush(stdout);

    /*
     * Single-threaded event loop: multiplex raw ICMP socket and stdin
     * using select(). This avoids threading issues with static musl/glibc
     * builds on aarch64 in Docker containers.
     */
    char line_buf[16384];
    size_t line_pos = 0;

    while (g_running) {
        fd_set fds;
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
        FD_ZERO(&fds);
        FD_SET(g_recv_sock, &fds);
        FD_SET(stdin_fd, &fds);

        int max_fd = (g_recv_sock > stdin_fd) ? g_recv_sock : stdin_fd;
        if (g_recv_sock6 != INVALID_RAW_SOCKET) {
            FD_SET(g_recv_sock6, &fds);
            if (g_recv_sock6 > max_fd) max_fd = g_recv_sock6;
        }

        int ret = select(max_fd + 1, &fds, NULL, NULL, &tv);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (ret > 0 && FD_ISSET(g_recv_sock, &fds))
            handle_icmp_packet();

        if (ret > 0 && g_recv_sock6 != INVALID_RAW_SOCKET &&
            FD_ISSET(g_recv_sock6, &fds))
            handle_icmpv6_packet();

        if (ret > 0 && FD_ISSET(stdin_fd, &fds)) {
            char chunk[4096];
            ssize_t nr = read(stdin_fd, chunk, sizeof(chunk));
            if (nr <= 0) {
                g_running = 0;
                break;
            }
            for (ssize_t i = 0; i < nr; i++) {
                if (chunk[i] == '\n') {
                    line_buf[line_pos] = '\0';
                    if (line_pos > 0)
                        process_command(line_buf);
                    line_pos = 0;
                } else if (line_pos < sizeof(line_buf) - 1) {
                    line_buf[line_pos++] = chunk[i];
                }
            }
        }
    }

#if defined(_WIN32)
    closesocket(g_recv_sock);
    if (g_recv_sock6 != INVALID_RAW_SOCKET)
        closesocket(g_recv_sock6);
    WSACleanup();
#else
    close(g_recv_sock);
    if (g_recv_sock6 != INVALID_RAW_SOCKET)
        close(g_recv_sock6);
#endif

    return 0;
}
