#ifndef ICMP_IMPLANT_H
#define ICMP_IMPLANT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define TLV_PARENT_FLAG  0x80

/* IPC message types (matching agent protocol) */
#define IPC_MSG_CALLBACK        0x20
#define IPC_MSG_METADATA_REQ    0x21
#define IPC_MSG_RESULT_REQ      0x22
#define IPC_MSG_SERVER_DATA     0x23

/* IPC child TLV types */
#define IPC_CHILD_COMMAND       0x01
#define IPC_CHILD_SEQNR         0x02
#define IPC_CHILD_IS_SUCCESS    0x03
#define IPC_CHILD_DATA          0x04

/* ICMP config TLV types (from serializeShellcodeConfig) */
#define CFG_TLV_SERVER_IP       0x02
#define CFG_TLV_SERVER_PUBKEY   0x03
#define CFG_TLV_BEACON_MIN      0x04
#define CFG_TLV_BEACON_MAX      0x05
#define CFG_TLV_SESSION_ID      0x07
#define CFG_TLV_PROTO_SEED      0x09

/* Protocol constants (matching PacketCodec.java) */
#define PROTO_TIMESTAMP_SIZE    8
#define PROTO_NONCE_SIZE        24
#define PROTO_MAC_SIZE          16
#define PROTO_INNER_HEADER_SIZE 8
#define PROTO_OVERHEAD          (PROTO_TIMESTAMP_SIZE + PROTO_NONCE_SIZE + PROTO_MAC_SIZE)
#define ICMP_MAX_DATA_SIZE      1400
#define MAX_PAYLOAD_PER_PACKET  (ICMP_MAX_DATA_SIZE - PROTO_OVERHEAD - PROTO_INNER_HEADER_SIZE)

/* Message types */
#define MSG_HEARTBEAT      0x00
#define MSG_INIT_REQ       0x01
#define MSG_INIT_RSP       0x02
#define MSG_POLL           0x03
#define MSG_DATA           0x04
#define MSG_ACK            0x05
#define MSG_CHECKIN        0x06
#define MSG_TASKING        0x07
#define MSG_RESULT         0x08
#define MSG_CONFIG_UPDATE  0x09

/* Fragment flags */
#define FLAG_FIRST_FRAG   0x01
#define FLAG_LAST_FRAG    0x02
#define FLAG_SINGLE       0x03
#define FLAG_MORE_FRAGS   0x04

/* Crypto sizes */
#define X25519_KEY_SIZE   32
#define XCHACHA_KEY_SIZE  32
#define SESSION_ID_SIZE   16
#define PROTO_SEED_SIZE   32

/* ICMP header */
#pragma pack(push, 1)
typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} icmp_hdr_t;
#pragma pack(pop)

#define ICMP_ECHO_REQUEST 8
#define ICMP_ECHO_REPLY   0

/* ICMP transport context */
typedef struct {
    int      sock_fd;
    uint32_t dest_addr;
    uint16_t icmp_id;
    uint16_t icmp_seq;
    uint8_t  recv_buf[4096];
} icmp_transport_t;

/* Session context */
typedef struct {
    uint8_t  state;
    uint8_t  shared_secret[XCHACHA_KEY_SIZE];
    uint8_t  local_private_key[X25519_KEY_SIZE];
    uint8_t  local_public_key[X25519_KEY_SIZE];
    uint8_t  remote_public_key[X25519_KEY_SIZE];
    uint8_t  ts_mask[8];
    uint8_t  init_key[XCHACHA_KEY_SIZE];
    uint32_t tx_counter;
    uint32_t rx_counter;
} session_t;

/* Parsed ICMP config */
typedef struct {
    char     server_ip[64];
    uint8_t  server_pubkey[X25519_KEY_SIZE];
    uint8_t  protocol_seed[PROTO_SEED_SIZE];
    uint32_t beacon_min_ms;
    uint32_t beacon_max_ms;
    uint8_t  session_id[SESSION_ID_SIZE];
} icmp_config_t;

/* Decoded packet */
typedef struct {
    uint32_t seq_num;
    uint8_t  msg_type;
    uint8_t  flags;
    uint16_t frag_id;
    uint16_t payload_len;
    uint8_t  payload[MAX_PAYLOAD_PER_PACKET];
} decoded_pkt_t;

/* TLV iteration helper */
typedef struct {
    uint8_t  type;
    bool     is_parent;
    uint32_t length;
    uint8_t *data;
} tlv_entry_t;

int  tlv_iter_next(const uint8_t **buf, size_t *remaining, tlv_entry_t *out);

/* Entry point (called by agent via dlopen/dlsym) */
void start(const char *pipe_path);

#endif
