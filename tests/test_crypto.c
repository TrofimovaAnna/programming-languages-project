#include "crypto.h"
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("  FAIL: %s (строка %d)\n", #c, __LINE__); ++fails; } else printf("  ok:   %s\n", #c); } while (0)

int main(void)
{
    kx_t a, b, c;
    session_t sa, sb, sc;
    uint8_t buf[256], dec[256];
    size_t bl, dl;
    uint64_t gap;
    const char *msg = "привет, Боб";

    printf("[обмен ключами]\n");
    CHECK(kx_generate(&a) == 0 && kx_generate(&b) == 0 && kx_generate(&c) == 0);
    CHECK(session_establish(&sa, &a, b.pub) == 0);
    CHECK(session_establish(&sb, &b, a.pub) == 0);
    CHECK(memcmp(sa.send_key, sb.recv_key, 32) == 0);  
    CHECK(memcmp(sa.recv_key, sb.send_key, 32) == 0);
    CHECK(memcmp(sa.send_key, sa.recv_key, 32) != 0);    
    CHECK(memcmp(sa.fingerprint, sb.fingerprint, 32) == 0);
    CHECK(session_establish(&sc, &a, a.pub) < 0);       
    { uint8_t z[32] = {0}; CHECK(session_establish(&sc, &a, z) < 0); } 

    printf("[шифрование]\n");
    CHECK(session_encrypt(&sa, (const uint8_t *)msg, strlen(msg), buf, &bl) == 0);
    CHECK(bl == strlen(msg) + CRYPTO_OVERHEAD);
    CHECK(memmem(buf, bl, msg, strlen(msg)) == NULL);    
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) == 0);
    CHECK(dl == strlen(msg) && memcmp(dec, msg, dl) == 0 && gap == 0);

    printf("[атаки]\n");
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) < 0);  
    session_encrypt(&sa, (const uint8_t *)msg, strlen(msg), buf, &bl);
    buf[10] ^= 1;
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) < 0);   
    buf[10] ^= 1;
    buf[bl - 1] ^= 1;
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) < 0);   
    buf[bl - 1] ^= 1;
    buf[7] ^= 1;                                                
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) < 0);
    buf[7] ^= 1;
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) == 0);  
    CHECK(session_decrypt(&sa, buf, bl, dec, &dl, &gap) < 0);   

    printf("[чужой ключ (сервер/MITM без секрета)]\n");
    CHECK(session_establish(&sc, &c, a.pub) == 0);
    session_encrypt(&sa, (const uint8_t *)msg, strlen(msg), buf, &bl);
    CHECK(session_decrypt(&sc, buf, bl, dec, &dl, &gap) < 0);

    printf("[пропуск сообщений]\n");
    session_encrypt(&sa, (const uint8_t *)"x", 1, buf, &bl);     
    session_encrypt(&sa, (const uint8_t *)"y", 1, buf, &bl);
    CHECK(session_decrypt(&sb, buf, bl, dec, &dl, &gap) == 0 && gap == 2 && dec[0] == 'y');

    printf("%s\n", fails ? "ТЕСТЫ НЕ ПРОЙДЕНЫ" : "ВСЕ ТЕСТЫ ПРОЙДЕНЫ");
    return fails != 0;
}
