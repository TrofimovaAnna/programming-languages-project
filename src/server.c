#define _GNU_SOURCE
#include "proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_CLIENTS    64
#define ROOM_CAPACITY  2
#define OUT_LIMIT      (256 * 1024)   
#define HELLO_TIMEOUT  10             
#define PING_IDLE      15             
#define DEAD_IDLE      45             

typedef struct {
    int      fd;
    int      active;
    int      ready;       
    int      closing;     
    char     addr[64];
    char     nick[MAX_NICK + 1];
    char     room[MAX_ROOM + 1];
    uint8_t  pub[PUB_LEN];
    time_t   connected_at, last_rx, last_ping;

    uint8_t  in[PROTO_MAX_FRAME];
    size_t   inlen;

    uint8_t *out;
    size_t   outlen, outoff, outcap;
} conn_t;

static conn_t clients[MAX_CLIENTS];
static volatile sig_atomic_t g_stop = 0;
static int g_verbose = 0;

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logf_(const char *fmt, ...)
{
    char ts[32];
    time_t t = time(NULL);
    struct tm tm;
    va_list ap;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%H:%M:%S", &tm);
    printf("[%s] ", ts);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void conn_flush(conn_t *c)
{
    while (c->outoff < c->outlen) {
        ssize_t n = send(c->fd, c->out + c->outoff, c->outlen - c->outoff, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            c->closing = 1;
            return;
        }
        c->outoff += (size_t)n;
    }
    c->outoff = c->outlen = 0;
}

static void conn_queue(conn_t *c, uint8_t type, const void *payload, uint32_t len)
{
    size_t need = PROTO_HDR_LEN + len;
    if (c->closing) return;
    if (c->outlen - c->outoff + need > OUT_LIMIT) {
        logf_("%s: очередь отправки переполнена, отключение", c->addr);
        c->closing = 1;
        return;
    }
    if (c->outoff && c->outlen + need > c->outcap) {
        memmove(c->out, c->out + c->outoff, c->outlen - c->outoff);
        c->outlen -= c->outoff;
        c->outoff = 0;
    }
    if (c->outlen + need > c->outcap) {
        size_t nc = c->outcap ? c->outcap : 1024;
        while (nc < c->outlen + need) nc *= 2;
        uint8_t *p = realloc(c->out, nc);
        if (!p) { c->closing = 1; return; }
        c->out = p;
        c->outcap = nc;
    }
    c->outlen += frame_build(c->out + c->outlen, type, payload, len);
    conn_flush(c);
}

static void conn_error(conn_t *c, uint8_t code, const char *text)
{
    uint8_t buf[1 + 128];
    size_t tl = strlen(text);
    if (tl > 127) tl = 127;
    buf[0] = code;
    memcpy(buf + 1, text, tl);
    conn_queue(c, MSG_ERROR, buf, (uint32_t)(1 + tl));
    c->closing = 1;
}

static conn_t *find_peer(const conn_t *me)
{
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        conn_t *o = &clients[i];
        if (o->active && o->ready && !o->closing && o != me && !strcmp(o->room, me->room))
            return o;
    }
    return NULL;
}

static int room_count(const char *room)
{
    int n = 0;
    for (int i = 0; i < MAX_CLIENTS; ++i)
        if (clients[i].active && clients[i].ready && !clients[i].closing &&
            !strcmp(clients[i].room, room))
            n++;
    return n;
}

static void conn_drop(conn_t *c)
{
    if (!c->active) return;
    if (c->ready) {
        conn_t *p = find_peer(c);
        if (p) conn_queue(p, MSG_PEER_LEAVE, NULL, 0);
        logf_("- %s (%s) вышел из комнаты '%s'", c->nick, c->addr, c->room);
    } else {
        logf_("- %s отключился", c->addr);
    }
    close(c->fd);
    free(c->out);
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

static void handle_hello(conn_t *c, const uint8_t *p, uint32_t len)
{
    uint8_t pub[PUB_LEN];
    char nick[MAX_NICK + 1], room[MAX_ROOM + 1];
    uint8_t buf[PUB_LEN + 1 + MAX_NICK];
    conn_t *peer;

    if (c->ready || parse_hello(p, len, pub, nick, room) < 0) {
        conn_error(c, ERR_BAD_HELLO, "некорректный HELLO");
        return;
    }
    if (room_count(room) >= ROOM_CAPACITY) {
        conn_error(c, ERR_ROOM_FULL, "комната занята (максимум 2 участника)");
        return;
    }
    peer = NULL;
    strcpy(c->room, room);
    c->ready = 0;
    for (int i = 0; i < MAX_CLIENTS; ++i)
        if (clients[i].active && clients[i].ready && !clients[i].closing &&
            !strcmp(clients[i].room, room)) { peer = &clients[i]; break; }
    if (peer && !strcmp(peer->nick, nick)) {
        conn_error(c, ERR_NICK_TAKEN, "ник уже используется в этой комнате");
        return;
    }

    strcpy(c->nick, nick);
    memcpy(c->pub, pub, PUB_LEN);
    c->ready = 1;
    logf_("+ %s (%s) вошёл в комнату '%s', pub=%02x%02x%02x%02x...", nick, c->addr, room,
          pub[0], pub[1], pub[2], pub[3]);
    conn_queue(c, MSG_WELCOME, NULL, 0);

    if (peer) {
        size_t n = pack_peer(buf, peer->pub, peer->nick);
        conn_queue(c, MSG_PEER_JOIN, buf, (uint32_t)n);
        n = pack_peer(buf, c->pub, c->nick);
        conn_queue(peer, MSG_PEER_JOIN, buf, (uint32_t)n);
        logf_("  комната '%s': %s <-> %s, публичные ключи обменены", room, peer->nick, nick);
    }
}

static void handle_data(conn_t *c, const uint8_t *p, uint32_t len)
{
    conn_t *peer = find_peer(c);
    if (!peer) { 
        static const char t[] = "нет собеседника";
        uint8_t buf[1 + sizeof t];
        buf[0] = ERR_NO_PEER;
        memcpy(buf + 1, t, sizeof t - 1);
        conn_queue(c, MSG_ERROR, buf, (uint32_t)sizeof t);
        return;
    }
    if (g_verbose) {
        char hex[2 * 24 + 1];
        size_t n = len < 24 ? len : 24;
        for (size_t i = 0; i < n; ++i) sprintf(hex + 2 * i, "%02x", p[i]);
        logf_("DATA %s -> %s, %u байт, шифротекст: %s%s", c->nick, peer->nick, len, hex,
              len > 24 ? "..." : "");
    } else {
        logf_("DATA %s -> %s, %u байт (непрозрачный шифротекст)", c->nick, peer->nick, len);
    }
    conn_queue(peer, MSG_DATA, p, len);
}

static void handle_frame(conn_t *c, uint8_t type, const uint8_t *p, uint32_t len)
{
    if (!c->ready && type != MSG_HELLO && type != MSG_BYE) {
        conn_error(c, ERR_PROTO, "ожидается HELLO");
        return;
    }
    switch (type) {
    case MSG_HELLO: handle_hello(c, p, len); break;
    case MSG_DATA:  handle_data(c, p, len);  break;
    case MSG_PING:  conn_queue(c, MSG_PONG, NULL, 0); break;
    case MSG_PONG:  break;
    case MSG_BYE:   c->closing = 1; break;
    default:        conn_error(c, ERR_PROTO, "неизвестный тип сообщения");
    }
}

static void conn_read(conn_t *c)
{
    for (;;) {
        ssize_t n = recv(c->fd, c->in + c->inlen, sizeof c->in - c->inlen, 0);
        if (n == 0) { c->closing = 1; return; }
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            c->closing = 1;
            return;
        }
        c->inlen += (size_t)n;
        c->last_rx = time(NULL);

        while (c->inlen >= PROTO_HDR_LEN && !c->closing) {
            uint8_t type;
            uint32_t len;
            if (proto_parse_header(c->in, &type, &len) < 0) {
                conn_error(c, ERR_PROTO, "неверный заголовок кадра");
                return;
            }
            if (c->inlen < PROTO_HDR_LEN + len) break;
            handle_frame(c, type, c->in + PROTO_HDR_LEN, len);
            c->inlen -= PROTO_HDR_LEN + len;
            memmove(c->in, c->in + PROTO_HDR_LEN + len, c->inlen);
        }
        if (c->closing) return;
    }
}

static void accept_new(int lfd)
{
    for (;;) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof sa;
        int fd = accept(lfd, (struct sockaddr *)&sa, &sl);
        if (fd < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                perror("accept");
            return;
        }
        conn_t *c = NULL;
        for (int i = 0; i < MAX_CLIENTS; ++i)
            if (!clients[i].active) { c = &clients[i]; break; }
        if (!c || set_nonblock(fd) < 0) {
            const char *t = "сервер перегружен";
            uint8_t buf[PROTO_HDR_LEN + 1 + 64], pl[1 + 64];
            pl[0] = ERR_OVERLOAD;
            memcpy(pl + 1, t, strlen(t));
            size_t n = frame_build(buf, MSG_ERROR, pl, (uint32_t)(1 + strlen(t)));
            send(fd, buf, n, MSG_NOSIGNAL);
            close(fd);
            logf_("отказ в соединении: нет свободных слотов");
            continue;
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        memset(c, 0, sizeof *c);
        c->fd = fd;
        c->active = 1;
        c->connected_at = c->last_rx = time(NULL);
        snprintf(c->addr, sizeof c->addr, "%s:%u", inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
        logf_("* новое соединение %s", c->addr);
    }
}

static void housekeeping(void)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        conn_t *c = &clients[i];
        if (!c->active || c->closing) continue;
        if (!c->ready && now - c->connected_at > HELLO_TIMEOUT) {
            conn_error(c, ERR_TIMEOUT, "таймаут HELLO");
        } else if (now - c->last_rx > DEAD_IDLE) {
            logf_("%s: нет активности %d с, отключение", c->nick[0] ? c->nick : c->addr, DEAD_IDLE);
            c->closing = 1;
        } else if (now - c->last_rx > PING_IDLE && now - c->last_ping >= PING_IDLE) {
            conn_queue(c, MSG_PING, NULL, 0);
            c->last_ping = now;
        }
    }
}

int main(int argc, char **argv)
{
    int port = 5555, opt;
    struct sockaddr_in sa;
    int lfd, one = 1;

    while ((opt = getopt(argc, argv, "p:vh")) != -1) {
        switch (opt) {
        case 'p': port = atoi(optarg); break;
        case 'v': g_verbose = 1; break;
        default:
            fprintf(stderr, "Использование: %s [-p порт] [-v]\n"
                            "-v  показывает начало защифрованного текста сообщений\n", argv[0]);
            return opt == 'h' ? 0 : 1;
        }
    }
    if (port <= 0 || port > 65535) { fprintf(stderr, "некорректный порт\n"); return 1; }

    struct sigaction sg = {0};
    sg.sa_handler = on_signal;
    sigaction(SIGINT, &sg, NULL);
    sigaction(SIGTERM, &sg, NULL);
    signal(SIGPIPE, SIG_IGN);

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) < 0) { perror("bind"); return 1; }
    if (listen(lfd, 16) < 0 || set_nonblock(lfd) < 0) { perror("listen"); return 1; }
    for (int i = 0; i < MAX_CLIENTS; ++i) clients[i].fd = -1;
    logf_("сервер запущен на порте %d (poll, до %d клиентов)", port, MAX_CLIENTS);

    while (!g_stop) {
        struct pollfd pfds[MAX_CLIENTS + 1];
        int idx[MAX_CLIENTS + 1], np = 0;

        pfds[np].fd = lfd; pfds[np].events = POLLIN; idx[np] = -1; np++;
        for (int i = 0; i < MAX_CLIENTS; ++i) {
            if (!clients[i].active) continue;
            pfds[np].fd = clients[i].fd;
            pfds[np].events = POLLIN | (clients[i].outoff < clients[i].outlen ? POLLOUT : 0);
            pfds[np].revents = 0;
            idx[np++] = i;
        }
        int r = poll(pfds, (nfds_t)np, 1000);
        if (r < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        for (int k = 0; k < np; k++) {
            if (!pfds[k].revents) continue;
            if (idx[k] < 0) { accept_new(lfd); continue; }
            conn_t *c = &clients[idx[k]];
            if (pfds[k].revents & POLLOUT) conn_flush(c);
            if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) conn_read(c);
        }
        housekeeping();
        for (int i = 0; i < MAX_CLIENTS; ++i)
            if (clients[i].active && clients[i].closing) {
                conn_flush(&clients[i]);
                conn_drop(&clients[i]);
            }
    }

    logf_("остановка сервера");
    for (int i = 0; i < MAX_CLIENTS; ++i)
        if (clients[i].active) { clients[i].closing = 1; conn_drop(&clients[i]); }
    close(lfd);
    return 0;
}
