#ifndef PROTO_H
#define PROTO_H

#include <stddef.h>
#include <stdint.h>

#define PROTO_MAGIC0       'E'
#define PROTO_MAGIC1       'M'
#define PROTO_VERSION      1
#define PROTO_HDR_LEN      8
#define PROTO_MAX_PAYLOAD  8192
#define PROTO_MAX_FRAME    (PROTO_HDR_LEN + PROTO_MAX_PAYLOAD)

#define PUB_LEN   32    // длина открытого ключа X25519
#define MAX_NICK  31
#define MAX_ROOM  31

enum msg_type {
    MSG_HELLO      = 1,
    MSG_WELCOME    = 2,  // регистрация успешна                      
    MSG_PEER_JOIN  = 3,  // данные собеседника  
    MSG_PEER_LEAVE = 4,  // собеседник отключился
    MSG_DATA       = 5,  // сервер не читает текст
    MSG_PING       = 6,
    MSG_PONG       = 7,
    MSG_ERROR      = 8,  
    MSG_BYE        = 9   // корректное завершение  
};

enum err_code {
    ERR_PROTO     = 1,
    ERR_BAD_HELLO = 2,
    ERR_ROOM_FULL = 3,
    ERR_NICK_TAKEN= 4,
    ERR_NO_PEER   = 5,
    ERR_TIMEOUT   = 6,
    ERR_OVERLOAD  = 7
};

// коды возврата frame_recv()
#define RECV_OK        0
#define RECV_CLOSED   -1   // соединение закрыто собеседником  
#define RECV_ERR      -2   // ошибка сокета, errno        
#define RECV_TIMEOUT  -3   // истёк SO_RCVTIMEO                       
#define RECV_PROTO    -4   // нарушение протокола (magic, версия, длина)

void proto_put_header(uint8_t *h, uint8_t type, uint32_t len);
int  proto_parse_header(const uint8_t *h, uint8_t *type, uint32_t *len);

size_t frame_build(uint8_t *out, uint8_t type, const void *payload, uint32_t len);

// блокирующие операции для клиента
int send_all(int fd, const void *buf, size_t len);
int frame_send(int fd, uint8_t type, const void *payload, uint32_t len);
int frame_recv(int fd, uint8_t *type, uint8_t *buf, uint32_t cap, uint32_t *len);

// кодирование, разбор полезной нагрузки
size_t pack_hello(uint8_t *out, const uint8_t pub[PUB_LEN], const char *nick, const char *room);
int    parse_hello(const uint8_t *p, size_t n, uint8_t pub[PUB_LEN],
                   char nick[MAX_NICK + 1], char room[MAX_ROOM + 1]);
size_t pack_peer(uint8_t *out, const uint8_t pub[PUB_LEN], const char *nick);
int    parse_peer(const uint8_t *p, size_t n, uint8_t pub[PUB_LEN], char nick[MAX_NICK + 1]);

int valid_name(const char *s, size_t max);

#endif
