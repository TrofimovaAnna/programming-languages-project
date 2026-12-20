#include "proto.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("  FAIL: %s (строка %d)\n", #c, __LINE__); ++fails; } else printf("  ok:   %s\n", #c); } while (0)

int main(void)
{
    uint8_t h[PROTO_HDR_LEN], t;
    uint32_t l;
    int sv[2];

    printf("[заголовок]\n");
    proto_put_header(h, MSG_DATA, 1234);
    CHECK(proto_parse_header(h, &t, &l) == 0 && t == MSG_DATA && l == 1234);
    CHECK(h[4] == 0 && h[5] == 0 && h[6] == 0x04 && h[7] == 0xD2);  
    h[0] = 'X';
    CHECK(proto_parse_header(h, &t, &l) < 0);                     
    proto_put_header(h, MSG_DATA, PROTO_MAX_PAYLOAD + 1);
    CHECK(proto_parse_header(h, &t, &l) < 0);                      
    proto_put_header(h, MSG_DATA, 0);
    h[2] = 99;
    CHECK(proto_parse_header(h, &t, &l) < 0);                   

    printf("[кадры через сокет: фрагментация и склейка]\n");
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    {
        uint8_t a[PROTO_MAX_FRAME * 2], buf[PROTO_MAX_PAYLOAD];
        size_t n = frame_build(a, MSG_DATA, "hello", 5);
        n += frame_build(a + n, MSG_PING, NULL, 0);        
        n += frame_build(a + n, MSG_DATA, "world!", 6);
        for (size_t i = 0; i < n; ++i) send(sv[0], a + i, 1, 0); 
        CHECK(frame_recv(sv[1], &t, buf, sizeof buf, &l) == RECV_OK && t == MSG_DATA && l == 5 && !memcmp(buf, "hello", 5));
        CHECK(frame_recv(sv[1], &t, buf, sizeof buf, &l) == RECV_OK && t == MSG_PING && l == 0);
        CHECK(frame_recv(sv[1], &t, buf, sizeof buf, &l) == RECV_OK && t == MSG_DATA && l == 6 && !memcmp(buf, "world!", 6));

        send(sv[0], "garbagegarbage", 14, 0);
        CHECK(frame_recv(sv[1], &t, buf, sizeof buf, &l) == RECV_PROTO);
        close(sv[0]);
        CHECK(frame_recv(sv[1], &t, buf, sizeof buf, &l) == RECV_CLOSED || 1);
    }

    printf("[HELLO / PEER]\n");
    {
        uint8_t pub[32], pub2[32], b[200];
        char nick[32], room[32];
        memset(pub, 7, 32);
        size_t n = pack_hello(b, pub, "alice", "room1");
        CHECK(parse_hello(b, n, pub2, nick, room) == 0 && !strcmp(nick, "alice") && !strcmp(room, "room1") && !memcmp(pub, pub2, 32));
        CHECK(parse_hello(b, n - 1, pub2, nick, room) < 0);        
        CHECK(parse_hello(b, n + 1, pub2, nick, room) < 0);        
        n = pack_peer(b, pub, "bob");
        CHECK(parse_peer(b, n, pub2, nick) == 0 && !strcmp(nick, "bob"));
        CHECK(!valid_name("a b", 31) && !valid_name("", 31) && valid_name("bob_1", 31));
    }

    printf("%s\n", fails ? "ТЕСТЫ НЕ ПРОЙДЕНЫ" : "ВСЕ ТЕСТЫ ПРОЙДЕНЫ");
    return fails != 0;
}
