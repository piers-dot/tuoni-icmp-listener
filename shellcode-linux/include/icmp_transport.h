#ifndef LINUX_ICMP_TRANSPORT_H
#define LINUX_ICMP_TRANSPORT_H

/*
 * ICMP transport layer for Linux.
 *
 * Tries SOCK_DGRAM first (unprivileged "ping sockets", available when
 * the process GID falls within /proc/sys/net/ipv4/ping_group_range).
 * Falls back to SOCK_RAW (requires root or CAP_NET_RAW).
 *
 * Key difference: SOCK_RAW receive includes the IP header prefix;
 * SOCK_DGRAM does not — data starts at the ICMP header directly.
 */

#include "linux_syscall.h"

/* ICMP types */
#define ICMP_ECHO_REPLY   0
#define ICMP_ECHO_REQUEST 8

/* ICMP header */
#pragma pack(push, 1)
typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} icmp_header_t;
#pragma pack(pop)

/* Transport context */
typedef struct {
    int      sock_fd;
    int      is_dgram;   /* 1 = SOCK_DGRAM (no IP hdr on recv), 0 = SOCK_RAW */
    uint32_t dest_addr;
    uint16_t icmp_id;
    uint16_t icmp_seq;
    uint8_t  recv_buf[4096];
} icmp_transport_t;

int  icmp_transport_init(icmp_transport_t *ctx, const char *server_ip);
void icmp_transport_close(icmp_transport_t *ctx);

int  icmp_transport_exchange(icmp_transport_t *ctx,
                             const uint8_t *send_data, uint16_t send_len,
                             uint8_t *reply_data, uint16_t *reply_len,
                             uint32_t timeout_ms);

#endif /* LINUX_ICMP_TRANSPORT_H */
