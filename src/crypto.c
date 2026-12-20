#include "crypto.h"

#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <string.h>
#include <stdio.h>

static const char HKDF_INFO[] = "e2ee-messenger v1 aes-256-gcm keys";
static const uint8_t AAD_TAG[] = "EM-DATA-v1";

int kx_generate(kx_t *k)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    size_t l = sizeof k->pub;
    int ok = 0;
    k->key = NULL;
    if (!ctx) return -1;
    if (EVP_PKEY_keygen_init(ctx) > 0 &&
        EVP_PKEY_keygen(ctx, &k->key) > 0 &&
        EVP_PKEY_get_raw_public_key(k->key, k->pub, &l) > 0 && l == 32)
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) { EVP_PKEY_free(k->key); k->key = NULL; return -1; }
    return 0;
}

void kx_free(kx_t *k)
{
    EVP_PKEY_free(k->key);
    k->key = NULL;
    OPENSSL_cleanse(k->pub, sizeof k->pub);
}

static int x25519_derive(EVP_PKEY *priv, const uint8_t peer[32], uint8_t out[32])
{
    EVP_PKEY *pp = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer, 32);
    EVP_PKEY_CTX *ctx = NULL;
    size_t l = 32;
    int ok = 0;
    uint8_t zero[32] = {0};
    if (!pp) return -1;
    ctx = EVP_PKEY_CTX_new(priv, NULL);
    if (ctx && EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_derive_set_peer(ctx, pp) > 0 &&
        EVP_PKEY_derive(ctx, out, &l) > 0 && l == 32 &&
        CRYPTO_memcmp(out, zero, 32) != 0) 
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pp);
    return ok ? 0 : -1;
}

static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    int ok = 0;
    if (!ctx) return -1;
    if (EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) > 0 &&
        EVP_PKEY_derive(ctx, okm, &okm_len) > 0)
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

int session_establish(session_t *s, const kx_t *me, const uint8_t peer_pub[32])
{
    uint8_t shared[32], salt[64], okm[64];
    const uint8_t *lo, *hi;
    int cmp = memcmp(me->pub, peer_pub, 32);
    unsigned int dl = 0;
    int rc = -1;

    memset(s, 0, sizeof *s);
    if (cmp == 0) return -1;

    if (x25519_derive(me->key, peer_pub, shared) < 0) return -1;

    lo = cmp < 0 ? me->pub : peer_pub;
    hi = cmp < 0 ? peer_pub : me->pub;
    memcpy(salt, lo, 32);
    memcpy(salt + 32, hi, 32);

    if (hkdf_sha256(shared, 32, salt, 64, (const uint8_t *)HKDF_INFO,
                    sizeof HKDF_INFO - 1, okm, 64) < 0)
        goto out;

    memcpy(s->send_key, cmp < 0 ? okm : okm + 32, KEY_LEN);
    memcpy(s->recv_key, cmp < 0 ? okm + 32 : okm, KEY_LEN);

    if (!EVP_Digest(salt, 64, s->fingerprint, &dl, EVP_sha256(), NULL)) goto out;
    s->ready = 1;
    rc = 0;
out:
    OPENSSL_cleanse(shared, sizeof shared);
    OPENSSL_cleanse(okm, sizeof okm);
    if (rc < 0) session_wipe(s);
    return rc;
}

void session_wipe(session_t *s)
{
    OPENSSL_cleanse(s, sizeof *s);
}

static void make_nonce(uint8_t nonce[12], uint64_t seq)
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; ++i)
        nonce[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
}

static void put_u64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

static void make_aad(uint8_t aad[sizeof AAD_TAG - 1 + 8], uint64_t seq)
{
    memcpy(aad, AAD_TAG, sizeof AAD_TAG - 1);
    put_u64(aad + sizeof AAD_TAG - 1, seq);
}

int session_encrypt(session_t *s, const uint8_t *pt, size_t plen, uint8_t *out, size_t *olen)
{
    EVP_CIPHER_CTX *c;
    uint8_t nonce[12], aad[sizeof AAD_TAG - 1 + 8];
    int l = 0, total = 0, ok = 0;
    uint64_t seq;

    if (!s->ready || s->send_seq == UINT64_MAX) return -1;
    seq = s->send_seq;
    make_nonce(nonce, seq);
    make_aad(aad, seq);
    put_u64(out, seq);

    c = EVP_CIPHER_CTX_new();
    if (!c) return -1;
    if (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(c, NULL, NULL, s->send_key, nonce) == 1 &&
        EVP_EncryptUpdate(c, NULL, &l, aad, (int)sizeof aad) == 1 &&
        EVP_EncryptUpdate(c, out + SEQ_LEN, &l, pt, (int)plen) == 1) {
        total = l;
        if (EVP_EncryptFinal_ex(c, out + SEQ_LEN + total, &l) == 1) {
            total += l;
            if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG_LEN, out + SEQ_LEN + total) == 1)
                ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(c);
    if (!ok) return -1;
    s->send_seq++;
    *olen = SEQ_LEN + (size_t)total + TAG_LEN;
    return 0;
}

int session_decrypt(session_t *s, const uint8_t *in, size_t inlen,
                    uint8_t *out, size_t *olen, uint64_t *gap)
{
    EVP_CIPHER_CTX *c;
    uint8_t nonce[12], aad[sizeof AAD_TAG - 1 + 8], tag[TAG_LEN];
    int l = 0, total = 0, ok = 0;
    uint64_t seq;
    size_t clen;

    if (!s->ready || inlen < CRYPTO_OVERHEAD) return -1;
    seq = get_u64(in);
    if (seq < s->recv_next) return -1;
    clen = inlen - CRYPTO_OVERHEAD;
    memcpy(tag, in + SEQ_LEN + clen, TAG_LEN);
    make_nonce(nonce, seq);
    make_aad(aad, seq);

    c = EVP_CIPHER_CTX_new();
    if (!c) return -1;
    if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(c, NULL, NULL, s->recv_key, nonce) == 1 &&
        EVP_DecryptUpdate(c, NULL, &l, aad, (int)sizeof aad) == 1 &&
        EVP_DecryptUpdate(c, out, &l, in + SEQ_LEN, (int)clen) == 1) {
        total = l;
        if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) == 1 &&
            EVP_DecryptFinal_ex(c, out + total, &l) == 1) {
            total += l;
            ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(c);
    if (!ok) { OPENSSL_cleanse(out, clen); return -1; }

    *gap = seq - s->recv_next;
    s->recv_next = seq + 1;
    *olen = (size_t)total;
    return 0;
}

void hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2 * i]     = H[in[i] >> 4];
        out[2 * i + 1] = H[in[i] & 15];
    }
    out[2 * n] = 0;
}

void fingerprint_str(const session_t *s, char *buf, size_t cap)
{
    size_t o = 0;
    for (int i = 0; i < 16 && o + 6 <= cap; ++i) {
        o += (size_t)snprintf(buf + o, cap - o, "%02X%s", s->fingerprint[i],
                              (i % 2 && i != 15) ? " " : "");
    }
}
