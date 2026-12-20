#include "proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

void proto_put_header(uint8_t *h, uint8_t type, uint32_t len)
{
    uint32_t be = htonl(len);
    h[0] = PROTO_MAGIC0;
    h[1] = PROTO_MAGIC1;
    h[2] = PROTO_VERSION;
    h[3] = type;
    memcpy(h + 4, &be, 4);
}

int proto_parse_header(const uint8_t *h, uint8_t *type, uint32_t *len)
{
    uint32_t be;
    if (h[0] != PROTO_MAGIC0 || h[1] != PROTO_MAGIC1 || h[2] != PROTO_VERSION)
        return -1;
    memcpy(&be, h + 4, 4);
    *len = ntohl(be);
    *type = h[3];
    if (*len > PROTO_MAX_PAYLOAD)
        return -1;
    return 0;
}

size_t frame_build(uint8_t *out, uint8_t type, const void *payload, uint32_t len)
{
    proto_put_header(out, type, len);
    if (len)
        memcpy(out + PROTO_HDR_LEN, payload, len);
    return PROTO_HDR_LEN + len;
}

int send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len) {
        ssize_t n = recv(fd, p, len, 0);
        if (n == 0) return RECV_CLOSED;
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return RECV_TIMEOUT;
            return RECV_ERR;
        }
        p += n;
        len -= (size_t)n;
    }
    return RECV_OK;
}

int frame_send(int fd, uint8_t type, const void *payload, uint32_t len)
{
    uint8_t buf[PROTO_MAX_FRAME];
    if (len > PROTO_MAX_PAYLOAD) { errno = EMSGSIZE; return -1; }
    size_t n = frame_build(buf, type, payload, len);
    return send_all(fd, buf, n);   
}

int frame_recv(int fd, uint8_t *type, uint8_t *buf, uint32_t cap, uint32_t *len)
{
    uint8_t hdr[PROTO_HDR_LEN];
    int rc = recv_all(fd, hdr, sizeof hdr);
    if (rc != RECV_OK) return rc;
    if (proto_parse_header(hdr, type, len) < 0 || *len > cap)
        return RECV_PROTO;
    if (*len) {
        rc = recv_all(fd, buf, *len);
        if (rc == RECV_TIMEOUT) rc = RECV_ERR;
        if (rc != RECV_OK) return rc;
    }
    return RECV_OK;
}

int valid_name(const char *s, size_t max)
{
    size_t n = strlen(s);
    if (n == 0 || n > max) return 0;
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)s[i] <= 0x20 || (unsigned char)s[i] >= 0x7f)
            return 0;
    return 1;
}

size_t pack_hello(uint8_t *out, const uint8_t pub[PUB_LEN], const char *nick, const char *room)
{
    size_t o = 0, nl = strlen(nick), rl = strlen(room);
    memcpy(out, pub, PUB_LEN); o += PUB_LEN;
    out[o++] = (uint8_t)nl; memcpy(out + o, nick, nl); o += nl;
    out[o++] = (uint8_t)rl; memcpy(out + o, room, rl); o += rl;
    return o;
}

int parse_hello(const uint8_t *p, size_t n, uint8_t pub[PUB_LEN],
                char nick[MAX_NICK + 1], char room[MAX_ROOM + 1])
{
    size_t o = 0, l;
    if (n < PUB_LEN + 2) return -1;
    memcpy(pub, p, PUB_LEN); o = PUB_LEN;
    l = p[o++];
    if (l == 0 || l > MAX_NICK || o + l + 1 > n) return -1;
    memcpy(nick, p + o, l); nick[l] = 0; o += l;
    l = p[o++];
    if (l == 0 || l > MAX_ROOM || o + l != n) return -1;
    memcpy(room, p + o, l); room[l] = 0;
    return (valid_name(nick, MAX_NICK) && valid_name(room, MAX_ROOM)) ? 0 : -1;
}

size_t pack_peer(uint8_t *out, const uint8_t pub[PUB_LEN], const char *nick)
{
    size_t nl = strlen(nick);
    memcpy(out, pub, PUB_LEN);
    out[PUB_LEN] = (uint8_t)nl;
    memcpy(out + PUB_LEN + 1, nick, nl);
    return PUB_LEN + 1 + nl;
}

int parse_peer(const uint8_t *p, size_t n, uint8_t pub[PUB_LEN], char nick[MAX_NICK + 1])
{
    size_t l;
    if (n < PUB_LEN + 2) return -1;
    memcpy(pub, p, PUB_LEN);
    l = p[PUB_LEN];
    if (l == 0 || l > MAX_NICK || PUB_LEN + 1 + l != n) return -1;
    memcpy(nick, p + PUB_LEN + 1, l); nick[l] = 0;
    return valid_name(nick, MAX_NICK) ? 0 : -1;
}
