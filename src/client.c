#define _GNU_SOURCE
#include "crypto.h"
#include "proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_PLAIN     1024
#define SERVER_SILENCE 45

static int            g_fd = -1;
static atomic_int     g_running = 1;
static atomic_int     g_debug = 0;
static kx_t           g_me;
static session_t      g_sess;
static int            g_peer_ready = 0;
static char           g_peer_nick[MAX_NICK + 1];
static const char    *g_nick;
static pthread_mutex_t st_mu   = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t send_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t out_mu  = PTHREAD_MUTEX_INITIALIZER;

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    va_list ap;
    pthread_mutex_lock(&out_mu);
    printf("\r\033[K");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n> ");
    fflush(stdout);
    pthread_mutex_unlock(&out_mu);
}

static void sanitize(char *s, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f) s[i] = '?';
}

static int send_frame_locked(uint8_t type, const void *p, uint32_t len)
{
    int rc;
    pthread_mutex_lock(&send_mu);
    rc = frame_send(g_fd, type, p, len);
    pthread_mutex_unlock(&send_mu);
    return rc;
}

static void stop_all(void)
{
    atomic_store(&g_running, 0);
    if (g_fd >= 0) shutdown(g_fd, SHUT_RDWR);  
}

static void on_peer_join(const uint8_t *p, uint32_t len)
{
    uint8_t pub[PUB_LEN];
    char nick[MAX_NICK + 1], fp[64];
    session_t ns;

    if (parse_peer(p, len, pub, nick) < 0) { say("[!] некорректный PEER_JOIN"); return; }
    if (session_establish(&ns, &g_me, pub) < 0) {
        say("[!] недопустимый ключ собеседника");
        return;
    }
    pthread_mutex_lock(&st_mu);
    g_sess = ns;
    g_peer_ready = 1;
    snprintf(g_peer_nick, sizeof g_peer_nick, "%s", nick);
    pthread_mutex_unlock(&st_mu);

    fingerprint_str(&ns, fp, sizeof fp);
    say("[система] %s подключился, канал зашифрован \n"
        "[система] Ключи: %s\n"
        "[система] Сверьте его с собеседником (это защита от подмены ключей)",
        nick, fp);
    session_wipe(&ns);
}

static void on_data(const uint8_t *p, uint32_t len)
{
    uint8_t pt[PROTO_MAX_PAYLOAD];
    size_t pl = 0;
    uint64_t gap = 0;
    char nick[MAX_NICK + 1];
    int rc;

    pthread_mutex_lock(&st_mu);
    rc = g_peer_ready ? session_decrypt(&g_sess, p, len, pt, &pl, &gap) : -1;
    snprintf(nick, sizeof nick, "%s", g_peer_nick);
    pthread_mutex_unlock(&st_mu);

    if (rc < 0) {
        say("[!] получено сообщение, которое не удалось прочитать или расшифровать");
        return;
    }
    if (pl > MAX_PLAIN) pl = MAX_PLAIN;
    pt[pl] = 0;
    sanitize((char *)pt, pl);
    if (gap) say("[!] пропущено сообщений: %llu (возможно сервер удалил их)", (unsigned long long)gap);
    say("[%s] %s", nick, (char *)pt);
    OPENSSL_cleanse(pt, sizeof pt);
}

static void *receiver(void *arg)
{
    uint8_t buf[PROTO_MAX_PAYLOAD];
    (void)arg;

    while (atomic_load(&g_running)) {
        uint8_t type;
        uint32_t len;
        int rc = frame_recv(g_fd, &type, buf, sizeof buf, &len);
        if (rc != RECV_OK) {
            if (atomic_load(&g_running)) {
                switch (rc) {
                case RECV_CLOSED:  say("[!] сервер закрыл соединение"); break;
                case RECV_TIMEOUT: say("[!] сервер молчит более %d с, соединение потеряно", SERVER_SILENCE); break;
                case RECV_PROTO:   say("[!] нарушение протокола со стороны сервера"); break;
                default:           say("[!] ошибка сети: %s", strerror(errno));
                }
            }
            break;
        }
        switch (type) {
        case MSG_WELCOME:
            say("[система] зарегистрирован на сервере, ожидаем собеседника");
            break;
        case MSG_PEER_JOIN:
            on_peer_join(buf, len);
            break;
        case MSG_PEER_LEAVE:
            pthread_mutex_lock(&st_mu);
            g_peer_ready = 0;
            session_wipe(&g_sess);
            pthread_mutex_unlock(&st_mu);
            say("[система] собеседник отключился");
            break;
        case MSG_DATA:
            on_data(buf, len);
            break;
        case MSG_PING:
            if (send_frame_locked(MSG_PONG, NULL, 0) < 0) { say("[!] не удалось ответить на PING"); goto out; }
            break;
        case MSG_PONG:
            break;
        case MSG_ERROR: {
            const char *txt = len > 1 ? (const char *)buf + 1 : "";
            int tl = len > 1 ? (int)len - 1 : 0;
            if (len >= 1 && buf[0] == ERR_NO_PEER) {
                say("[сервер] %.*s", tl, txt);
            } else {
                say("[сервер] ошибка: %.*s", tl, txt);
                goto out;
            }
            break;
        }
        default:
            break;
        }
    }
out:
    stop_all();
    return NULL;
}

static int connect_to(const char *host, const char *port)
{
    struct addrinfo hints = {0}, *res, *ai;
    int fd = -1, rc;

    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    rc = getaddrinfo(host, port, &hints, &res);
    if (rc) { fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rc)); return -1; }
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) fprintf(stderr, "не удалось подключиться к %s:%s: %s\n", host, port, strerror(errno));
    return fd;
}

static void send_text(const char *line, size_t n)
{
    uint8_t out[MAX_PLAIN + CRYPTO_OVERHEAD];
    size_t ol = 0;
    int rc;

    pthread_mutex_lock(&st_mu);
    rc = g_peer_ready ? session_encrypt(&g_sess, (const uint8_t *)line, n, out, &ol) : -2;
    pthread_mutex_unlock(&st_mu);

    if (rc == -2) { say("[система] собеседник ещё не подключён, сообщение не отправлено"); return; }
    if (rc < 0)   { say("[!] ошибка шифрования"); return; }

    if (atomic_load(&g_debug)) {
        char hex[2 * 40 + 1];
        size_t k = ol < 40 ? ol : 40;
        hex_encode(out, k, hex);
        say("[debug] в сеть уходит %zu байт: %s%s", ol, hex, ol > 40 ? "..." : "");
    }
    if (send_frame_locked(MSG_DATA, out, (uint32_t)ol) < 0) {
        say("[!] ошибка отправки: %s", strerror(errno));
        stop_all();
    }
}

static void handle_line(char *line, size_t n)
{
    if (n == 0) return;
    if (line[0] == '/') {
        if (!strcmp(line, "/quit") || !strcmp(line, "/exit")) {
            stop_all();
        } else if (!strcmp(line, "/fp")) {
            char fp[64];
            pthread_mutex_lock(&st_mu);
            int ok = g_peer_ready;
            if (ok) fingerprint_str(&g_sess, fp, sizeof fp);
            pthread_mutex_unlock(&st_mu);
            if (ok) say("[система] отпечаток ключей: %s", fp);
            else    say("[система] сессия ещё не установлена");
        } else if (!strcmp(line, "/debug")) {
            int v = !atomic_load(&g_debug);
            atomic_store(&g_debug, v);
            say("[система] отладочный вывод защифрованного текста: %s", v ? "включён" : "выключен");
        } else {
            say("Команды: /fp - отпечаток ключей, /debug - показывать защифрованный текст, /quit - выход");
        }
        return;
    }
    if (n > MAX_PLAIN) { say("[система] сообщение слишком длинное (максимум %d байт)", MAX_PLAIN); return; }
    send_text(line, n);
}

int main(int argc, char **argv)
{
    pthread_t th;
    uint8_t hello[PUB_LEN + 2 + MAX_NICK + MAX_ROOM];
    char linebuf[MAX_PLAIN + 256];
    size_t llen = 0;
    int eof = 0;

    if (argc != 5) {
        fprintf(stderr, "Использование: %s <сервер> <порт> <ник> <комната>\n", argv[0]);
        return 1;
    }
    g_nick = argv[3];
    if (!valid_name(argv[3], MAX_NICK) || !valid_name(argv[4], MAX_ROOM)) {
        fprintf(stderr, "ник и комната: 1-31 печатных ASCII символов без пробелов\n");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);

    if (kx_generate(&g_me) < 0) { fprintf(stderr, "ошибка генерации ключей X25519\n"); return 1; }
    printf("ключевая пара X25519 создана, секретный ключ в памяти этого процесса.\n");

    g_fd = connect_to(argv[1], argv[2]);
    if (g_fd < 0) return 1;
    int one = 1;
    setsockopt(g_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(g_fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    struct timeval tv = { SERVER_SILENCE, 0 };
    setsockopt(g_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    size_t hl = pack_hello(hello, g_me.pub, argv[3], argv[4]);
    if (frame_send(g_fd, MSG_HELLO, hello, (uint32_t)hl) < 0) {
        perror("send HELLO");
        return 1;
    }
    if (pthread_create(&th, NULL, receiver, NULL) != 0) { perror("pthread_create"); return 1; }

    printf("Команды: /fp, /debug, /quit\n> ");
    fflush(stdout);

    while (atomic_load(&g_running)) {
        struct pollfd p = { .fd = STDIN_FILENO, .events = POLLIN };
        int r = poll(&p, 1, 200);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) continue;
        ssize_t n = read(STDIN_FILENO, linebuf + llen, sizeof linebuf - llen);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) eof = 1;
        else llen += (size_t)n;

        char *nl;
        while ((nl = memchr(linebuf, '\n', llen)) != NULL) {
            size_t ln = (size_t)(nl - linebuf);
            if (ln && linebuf[ln - 1] == '\r') ln--;
            linebuf[ln] = 0;
            handle_line(linebuf, ln);
            size_t used = (size_t)(nl - linebuf) + 1;
            memmove(linebuf, linebuf + used, llen - used);
            llen -= used;
        }
        if (llen == sizeof linebuf) llen = 0;    
        if (eof) break;
    }

    if (atomic_load(&g_running)) {               
        send_frame_locked(MSG_BYE, NULL, 0);
        stop_all();
    }
    pthread_join(th, NULL);
    close(g_fd);
    session_wipe(&g_sess);
    kx_free(&g_me);
    printf("\nДо свидания.\n");
    return 0;
}
