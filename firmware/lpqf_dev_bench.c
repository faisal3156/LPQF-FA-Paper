/*
 * LPQF-FA device-side cost benchmark for Arm Cortex-M4 (Marhala C).
 *
 * Runs the device operations of one LPQF-FA authentication step and reports their cost:
 *   - fast (symmetric) step : 9 HMAC-SHA256 calls (request: HMAC + HKDF32 + HMAC; reply: HKDF32 + HMAC + HKDF32)
 *   - full (ML-KEM) step    : ML-KEM-512 encapsulation + SHA-256 of the fog key (800 B) + possession tag (HMAC) + the same 9 HMAC calls
 *   - identity proof        : ML-KEM-512 encapsulation + SHA-256 of the ciphertext (768 B) + 1 HMAC (secure-element tag)
 *                             + HKDF32 + AES-256-GCM seal of 32 B under 40 B of associated data
 *
 * ML-KEM-512 is pqm4's m4fspeed implementation (Cortex-M4 assembly); SHA-256 is mupq/common/sha2.c; AES is
 * pqm4's common/aes.c (encrypt-only, table based for Cortex-M4); HMAC, HKDF and GCM (GHASH) are written here.
 *
 * Two counters are printed for each operation:
 *   ticks  : hal_get_time() (SysTick). In QEMU with "-icount shift=0" every instruction takes 1 ns and SysTick runs at
 *            25 MHz, so instructions = ticks * 40 (resolution 40 instructions).
 *   cyccnt : DWT->CYCCNT, the core cycle counter. It counts real cycles on a physical Cortex-M4 board
 *            (e.g. nRF52840, STM32F4); QEMU does not model it.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "hal.h"
#include "api.h"
#include "sha2.h"
#include "aes.h"
#include "randombytes.h"

#define DWT_CTRL   (*(volatile uint32_t *)0xE0001000u)
#define DWT_CYCCNT (*(volatile uint32_t *)0xE0001004u)
#define DEMCR      (*(volatile uint32_t *)0xE000EDFCu)

static void cyc_init(void) { DEMCR |= (1u << 24); DWT_CYCCNT = 0; DWT_CTRL |= 1u; }

/* ---------------- HMAC-SHA256, HKDF ---------------- */
static void hmac_sha256(uint8_t out[32], const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen) {
    uint8_t k0[64], pad[64], ih[32];
    sha256ctx c;
    memset(k0, 0, 64);
    if (klen > 64) sha256(k0, key, klen); else memcpy(k0, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
    sha256_inc_init(&c); sha256_inc_blocks(&c, pad, 1); sha256_inc_finalize(ih, &c, msg, mlen);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
    sha256_inc_init(&c); sha256_inc_blocks(&c, pad, 1); sha256_inc_finalize(out, &c, ih, 32);
}
/* HKDF-Extract + one HKDF-Expand block (32-byte output) = 2 HMAC calls */
static void hkdf32(uint8_t out[32], const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                   const uint8_t *info, size_t nlen) {
    uint8_t prk[32], t[96];
    hmac_sha256(prk, salt, slen, ikm, ilen);
    memcpy(t, info, nlen); t[nlen] = 1;
    hmac_sha256(out, prk, 32, t, nlen + 1);
}

/* ---------------- AES-256-GCM (seal only, 12-byte IV) ---------------- */
static void gf_mul(uint8_t x[16], const uint8_t h[16]) {
    uint8_t z[16] = {0}, v[16];
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        if (x[i >> 3] & (0x80 >> (i & 7))) for (int j = 0; j < 16; j++) z[j] ^= v[j];
        uint8_t lsb = v[15] & 1;
        for (int j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
}
static void ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t *d, size_t n) {
    while (n) { size_t l = n < 16 ? n : 16; for (size_t i = 0; i < l; i++) y[i] ^= d[i]; gf_mul(y, h); d += l; n -= l; }
}
static void aes256gcm_seal(uint8_t *ct, uint8_t tag[16], const uint8_t key[32], const uint8_t iv[12],
                           const uint8_t *pt, size_t plen, const uint8_t *ad, size_t alen) {
    aes256ctx ctx; uint8_t h[16] = {0}, j0[16], ctr[16], ks[16], y[16] = {0}, len[16];
    aes256_ecb_keyexp(&ctx, key);
    aes256_ecb(h, h, 1, &ctx);
    memcpy(j0, iv, 12); j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memcpy(ctr, j0, 16);
    for (size_t off = 0; off < plen; off += 16) {
        uint32_t c = ((uint32_t)ctr[12] << 24 | (uint32_t)ctr[13] << 16 | (uint32_t)ctr[14] << 8 | ctr[15]) + 1;
        ctr[12] = c >> 24; ctr[13] = c >> 16; ctr[14] = c >> 8; ctr[15] = c;
        aes256_ecb(ks, ctr, 1, &ctx);
        for (size_t i = 0; i < 16 && off + i < plen; i++) ct[off + i] = pt[off + i] ^ ks[i];
    }
    ghash_update(y, h, ad, alen); ghash_update(y, h, ct, plen);
    memset(len, 0, 16);
    uint64_t ab = (uint64_t)alen * 8, cb = (uint64_t)plen * 8;
    for (int i = 0; i < 8; i++) { len[7 - i] = (uint8_t)(ab >> (8 * i)); len[15 - i] = (uint8_t)(cb >> (8 * i)); }
    ghash_update(y, h, len, 16);
    aes256_ecb(ks, j0, 1, &ctx);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ ks[i];
    aes256_ctx_release(&ctx);
}

/* ---------------- device operations ---------------- */
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ctk[CRYPTO_CIPHERTEXTBYTES], ss[CRYPTO_BYTES];
static uint8_t K[32], Kmac[32], out[32], buf[64], hk[32], box[48], tag[16];

static void __attribute__((noinline)) op_hmac(void) { hmac_sha256(out, K, 32, buf, 40); }
static void __attribute__((noinline)) op_fast(void) {
    /* request: pseudonym (HMAC), K_mac (HKDF32), request MAC (HMAC) */
    hmac_sha256(buf, K, 32, (const uint8_t *)"pid\0\0\0\0\0\0\0\0", 11);
    hkdf32(Kmac, K, 32, buf, 16, (const uint8_t *)"LPQF mac", 8);
    hmac_sha256(out, Kmac, 32, buf, 60);
    /* reply: K_i (HKDF32), reply MAC check (HMAC), ratchet (HKDF32) */
    hkdf32(hk, K, 32, out, 32, (const uint8_t *)"LPQF ki", 7);
    hmac_sha256(out, hk, 32, buf, 48);
    hkdf32(K, hk, 32, K, 32, (const uint8_t *)"LPQF ratchet", 12);
}
static void __attribute__((noinline)) op_sha800(void) { sha256(out, pk, 800); }
static void __attribute__((noinline)) op_encaps(void) { crypto_kem_enc(ctk, ss, pk); }
static void __attribute__((noinline)) op_full(void) { crypto_kem_enc(ctk, ss, pk); sha256(out, pk, 800); hmac_sha256(out, ss, 32, buf, 40); op_fast(); }   /* + possession tag under ss over pseudonym, nonce and time */
static void __attribute__((noinline)) op_idproof(void) {
    crypto_kem_enc(ctk, ss, pk);
    sha256(out, ctk, CRYPTO_CIPHERTEXTBYTES);
    hmac_sha256(buf, K, 32, out, 32);                              /* secure-element tag tau */
    hkdf32(hk, ss, 32, buf, 24, (const uint8_t *)"LPQF-FA v2 idproof", 18);
    aes256gcm_seal(box, tag, hk, buf + 32, buf, 32, buf, 40);
}

typedef void (*opfn)(void);
#ifdef DEVICE_ONLY
volatile uint8_t sink;
int main(void) {            /* footprint build: the device operations only (fast step, full step, identity proof) */
    for (;;) { op_fast(); op_full(); op_idproof(); sink ^= K[0] ^ ctk[0] ^ tag[0]; }
}
#else
static void measure(const char *name, opfn f, int reps) {
    char s[160];
    uint64_t tmin = ~0ull; uint32_t cmin = ~0u;
    for (int r = 0; r < reps; r++) {
        uint32_t c0 = DWT_CYCCNT; uint64_t t0 = hal_get_time();
        f();
        uint64_t t1 = hal_get_time(); uint32_t c1 = DWT_CYCCNT;
        if (t1 - t0 < tmin) tmin = t1 - t0;
        if (c1 - c0 < cmin) cmin = c1 - c0;
    }
    snprintf(s, sizeof s, "RESULT %s ticks=%llu cyccnt=%lu", name, (unsigned long long)tmin, (unsigned long)cmin);
    hal_send_str(s);
}


#define STACK_PROBE 16384u
static uint32_t __attribute__((noinline)) stack_use(opfn f) {
    volatile uint8_t *sp; __asm volatile ("mov %0, sp" : "=r"(sp));
    volatile uint8_t *lo = sp - STACK_PROBE;
    for (volatile uint8_t *q = lo; q < sp - 16; q++) *q = 0xA5;
    f();
    volatile uint8_t *q = lo; while (q < sp - 16 && *q == 0xA5) q++;
    return (uint32_t)(sp - q);
}
static void stack_report(const char *name, opfn f) {
    char s[96]; snprintf(s, sizeof s, "STACK %s bytes=%lu", name, (unsigned long)stack_use(f)); hal_send_str(s);
}

/* known-answer checks for the hand-written primitives (RFC 4231 test case 2; NIST GCM test case 14) */
static int selftest(void) {
    uint8_t o[32]; int ok = 1;
    static const uint8_t exp_hmac[32] = {0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
                                         0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43};
    hmac_sha256(o, (const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28);
    ok &= memcmp(o, exp_hmac, 32) == 0;
    uint8_t k[32] = {0}, iv[12] = {0}, p[16] = {0}, c[16], t[16];
    static const uint8_t exp_c[16] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18};
    static const uint8_t exp_t[16] = {0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    aes256gcm_seal(c, t, k, iv, p, 16, p, 0);
    ok &= memcmp(c, exp_c, 16) == 0 && memcmp(t, exp_t, 16) == 0;
    /* ML-KEM round trip */
    uint8_t ss2[CRYPTO_BYTES];
    crypto_kem_keypair(pk, sk); crypto_kem_enc(ctk, ss, pk); crypto_kem_dec(ss2, ctk, sk);
    ok &= memcmp(ss, ss2, CRYPTO_BYTES) == 0;
    return ok;
}

int main(void) {
    hal_setup(CLOCK_BENCHMARK);
    cyc_init();
    hal_send_str("LPQF-FA device benchmark");
    hal_send_str(selftest() ? "SELFTEST OK" : "SELFTEST FAIL");
    randombytes(K, 32); randombytes(buf, 64);
    measure("hmac_sha256_40B", op_hmac, 5);
    measure("fast_step_9hmac", op_fast, 5);
    measure("sha256_800B", op_sha800, 5);
    measure("mlkem512_encaps", op_encaps, 5);
    measure("full_step", op_full, 5);
    measure("identity_proof", op_idproof, 5);
    stack_report("fast_step", op_fast);
    stack_report("full_step", op_full);
    stack_report("identity_proof", op_idproof);
    hal_send_str("DONE");
    while (1);
    return 0;
}
#endif
