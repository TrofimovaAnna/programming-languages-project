#ifndef CRYPTO_H
#define CRYPTO_H

#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

#define KEY_LEN  32
#define TAG_LEN  16
#define SEQ_LEN  8
#define CRYPTO_OVERHEAD (SEQ_LEN + TAG_LEN)

typedef struct {
    EVP_PKEY *key;            // секретный ключ X25519, только в процессе
    uint8_t   pub[32];        // открытый ключ, уходит в сеть
} kx_t;

typedef struct {
    int      ready;
    uint8_t  send_key[KEY_LEN];
    uint8_t  recv_key[KEY_LEN];
    uint64_t send_seq;        // след seq для отправки
    uint64_t recv_next;       // минимально допустимый seq
    uint8_t  fingerprint[32]; // SHA-256(lo_pub || hi_pub)
} session_t;

int  kx_generate(kx_t *k);
void kx_free(kx_t *k);

int  session_establish(session_t *s, const kx_t *me, const uint8_t peer_pub[32]);
void session_wipe(session_t *s);

int  session_encrypt(session_t *s, const uint8_t *pt, size_t plen, uint8_t *out, size_t *olen);

int  session_decrypt(session_t *s, const uint8_t *in, size_t inlen,
                     uint8_t *out, size_t *olen, uint64_t *gap);

void fingerprint_str(const session_t *s, char *buf, size_t cap);
void hex_encode(const uint8_t *in, size_t n, char *out);

#endif
