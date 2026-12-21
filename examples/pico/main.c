/* Experiment 167. Fixed public packets only. USB CDC, RP2040. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "hardware/clocks.h"
#include "hardware/structs/systick.h"
#include "hardware/xip_cache.h"
#include "kernels.h"

#define REPS 64u
#define MASK 0xffffffu
#define RAMFN(name) __attribute__((noinline, noclone, section(".time_critical." #name))) name
#define ALIGNED __attribute__((aligned(16)))
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    const char *name;
    unsigned code_bytes, ctx_bytes, workspace, in_sram;
    action init, seal, open_msg;
} implementation;

static const implementation algs[] = {
    {"XIP-open", IMAGE_SIZE, 104, 0, 0, xip_init, xip_seal, xip_open_msg},
    {"XIP-work", IMAGE_SIZE, 104, 1, 0, xip_init, xip_seal, xip_open_work},
    {"XIP-private", IMAGE_SIZE, 104, 0, 0, xip_init, xip_seal, xip_open_private},
    {"RAM-open", IMAGE_SIZE, 104, 0, 1, ram_init, ram_seal, ram_open_msg},
    {"RAM-work", IMAGE_SIZE, 104, 1, 1, ram_init, ram_seal, ram_open_work},
    {"RAM-private", IMAGE_SIZE, 104, 0, 1, ram_init, ram_seal, ram_open_private}};
extern const uint8_t known[];
extern int probe(action, packet *, void *);
static const unsigned lengths[] = {0, 8, 64, 1024};
static uint8_t ALIGNED key[32], ALIGNED iv[16], ALIGNED aad[16];
/* No other core, interrupt handler, USB or DMA has access to the private
   output or temporary plaintext. Do not publish a buffer before success. */
static uint8_t ALIGNED plain[1024], ALIGNED cipher[1024], ALIGNED out[1040];
static uint8_t ALIGNED work[1040], ALIGNED mac[16];
static uint8_t ALIGNED ctx[104], ALIGNED stack_area[4096];
static unsigned hz, overhead;
typedef struct {
    uint32_t min, avg;
} stats;
typedef struct {
    stats cold, warm;
    unsigned touched;
} result;
static result times[COUNT(algs)][COUNT(lengths)];
static inline __attribute__((always_inline)) uint32_t tick(void) {
    __asm volatile("" ::: "memory");
    uint32_t t = systick_hw->cvr;
    __asm volatile("" ::: "memory");
    return t;
}
static uint32_t RAMFN(calibrate)(void) {
    uint32_t best = MASK;
    for (unsigned i = 0; i < 2000; i++) {
        uint32_t a = tick(), b = tick(), d = (a - b) & MASK;
        if (d < best)
            best = d;
    }
    return best;
}
/* f, p and the active stack live in registers/SRAM. Both timed paths run
   through the same BLX instruction sequence. The cache flush and the status test are outside. */
static int RAMFN(series)(action f, packet *p, int cold, stats *s) {
    uint32_t best = MASK, sum = 0;
    if (f(p))
        return 0;
    for (unsigned i = 0; i < REPS; i++) {
        if (cold)
            xip_cache_invalidate_all();
        uint32_t a = tick();
        int rc = f(p);
        uint32_t b = tick();
        if (rc)
            return 0;
        uint32_t d = (a - b) & MASK;
        if (d <= overhead)
            return 0;
        d -= overhead;
        if (d < best)
            best = d;
        sum += d;
    }
    s->min = best;
    s->avg = sum / REPS;
    return 1;
}

static packet request(const implementation *a, unsigned n, int decrypt) {
    return (packet){ctx,
                    key,
                    iv,
                    aad,
                    decrypt ? cipher : plain,
                    decrypt ? out : cipher,
                    mac,
                    16,
                    n,
                    a->workspace && n ? work : NULL,
                    a->workspace ? n : 0};
}
static const uint8_t *expected(unsigned j) {
    static const unsigned offsets[] = {0, 16, 40, 120};
    return known + offsets[j];
}
static int all(const uint8_t *p, unsigned n, uint8_t v) {
    while (n--)
        if (*p++ != v)
            return 0;
    return 1;
}
static void reset_buffers(void) {
    memset(out, 0xa5, sizeof out);
    memset(work, 0xa5, sizeof work);
}
static int valid_output(const implementation *a, unsigned n) {
    unsigned used = a->workspace ? n : 0;
    return !memcmp(out, plain, n) && all(out + n, 16, 0xa5) && all(work, used, 0) &&
           all(work + used, 16, 0xa5);
}
/* Each operation gets a separate 4 KiB scratch stack, outside timing.
   Report the number of bytes from the top down to the deepest write. */
static unsigned fallback_peak, inplace_peak;
static int stack_probe(action f, packet *p, result *r) {
    for (unsigned fill = 0x5a; fill <= 0xa5; fill += 0x4b) {
        /* Restore the in-place ciphertext before each stack fill. */
        if (p->src == out && p->dst == out)
            memcpy(out, cipher, p->n);
        memset(stack_area, fill, sizeof stack_area);
        if (probe(f, p, stack_area + sizeof stack_area))
            return 0;
        unsigned i = 0;
        while (i < sizeof stack_area && stack_area[i] == fill)
            i++;
        if (i < 64)
            return 0;
        unsigned used = (sizeof stack_area - i + 3u) & ~3u;
        if (used > r->touched)
            r->touched = used;
    }
    return 1;
}

/* Exercise the actual embedded seal and open paths outside timing. */
static int verify_overlap(const implementation *a) {
    const int shifts[] = {1, 8, -8};
    for (unsigned i = 0; i < COUNT(shifts); ++i) {
        packet p = request(a, 32, 1);
        reset_buffers();
        p.src = out + 8;
        p.dst = out + 8 + shifts[i];
        if (a->init(&p) || a->seal(&p) != -2 || a->open_msg(&p) != -2 ||
            !all(out, sizeof out, 0xa5) || !all(work, sizeof work, 0xa5))
            return 0;
    }
    if (a->open_msg == xip_open_private || a->open_msg == ram_open_private) {
        packet p = request(a, 8, 1);
        uint8_t *reserved[] = {ctx, iv, aad, mac};
        for (unsigned i = 0; i < COUNT(reserved); ++i) {
            p.dst = reserved[i];
            if (a->init(&p) || a->open_msg(&p) != -2)
                return 0;
        }
    }
    return 1;
}

static int verify_one(const implementation *a, unsigned i) {
    if (!verify_overlap(a))
        return 0;
    for (unsigned j = 0; j < COUNT(lengths); j++) {
        unsigned n = lengths[j];
        const uint8_t *v = expected(j);
        packet enc = request(a, n, 0), dec = request(a, n, 1);
        memset(cipher, 0xa5, n);
        memset(mac, 0xa5, 16);
        if (a->init(&enc) || a->seal(&enc) || memcmp(cipher, v, n) || memcmp(mac, v + n, 16))
            return 0;
        reset_buffers();
        if (a->init(&dec) || a->open_msg(&dec) || !valid_output(a, n))
            return 0;
        reset_buffers();
        mac[7] ^= 1;
        if (a->init(&dec) || a->open_msg(&dec) != -1)
            return 0;
        if (!all(out, n, 0))
            return 0;
        if (a->workspace && !all(work, n, 0))
            return 0;
        if (!all(out + n, 16, 0xa5) || !all(work + n, 16, 0xa5))
            return 0;
        mac[7] ^= 1;
        if (n && a->workspace) {
            dec.capacity = n - 1;
            if (a->open_msg(&dec) != -2)
                return 0;
            dec.capacity = n;
            dec.work = out;
            if (a->open_msg(&dec) != -2)
                return 0;
            dec.work = work;
        }
        reset_buffers();
        if (n && i % 3 != 0) {
            result extra = {0};
            packet alt = dec;
            alt.work = NULL;
            alt.capacity = 0;
            if (!a->workspace)
                alt.src = out;
            if (a->init(&alt) || !stack_probe(a->open_msg, &alt, &extra) ||
                memcmp(out, plain, n) || !extra.touched || extra.touched > 168)
                return 0;
            unsigned *peak = a->workspace ? &fallback_peak : &inplace_peak;
            if (*peak < extra.touched) *peak = extra.touched;
            reset_buffers();
        }
        if (a->init(&dec) || !stack_probe(a->open_msg, &dec, &times[i][j]) || !valid_output(a, n) ||
            memcmp(cipher, v, n) || memcmp(mac, v + n, 16))
            return 0;
    }
    return 1;
}
static int bench_one(const implementation *a, unsigned i) {
    for (unsigned j = 0; j < COUNT(lengths); j++) {
        unsigned n = lengths[j];
        const uint8_t *v = expected(j);
        packet p = request(a, n, 1);
        memcpy(cipher, v, n);
        memcpy(mac, v + n, 16);
        result *r = &times[i][j];
        for (int cold = 1; cold >= 0; cold--) {
            reset_buffers();
            if (a->init(&p) || !series(a->open_msg, &p, cold, cold ? &r->cold : &r->warm) ||
                !valid_output(a, n) || memcmp(cipher, v, n) || memcmp(mac, v + n, 16))
                return 0;
        }
    }
    return 1;
}
static void report(void) {
    printf("name          B | coldMin coldAvg | warmMin warmAvg | stkB workB RAM+B | MB/s\r\n");
    for (unsigned j = 0; j < COUNT(lengths); j++) {
        unsigned n = lengths[j];
        for (unsigned i = 0; i < COUNT(algs); i++) {
            const implementation *a = &algs[i];
            const result *r = &times[i][j];
            unsigned t = r->warm.min, w = a->workspace ? n : 0;
            unsigned ram = r->touched + w + a->ctx_bytes + (a->in_sram ? a->code_bytes : 0);
            unsigned mb = ((uint64_t)n * hz + 5000ull * t) / (10000ull * t);
            printf("%-11s %4u | %7u %7u | %7u %7u | %4u %5u %5u | %u.%02u\r\n", a->name, n,
                   (unsigned)r->cold.min, (unsigned)r->cold.avg, t, (unsigned)r->warm.avg,
                   r->touched, w, ram, mb / 100, mb % 100);
        }
    }
}
static int seal_rows(void) {
    for (unsigned i = 0; i < COUNT(algs); i += 3) {
        const implementation *a = &algs[i];
        for (unsigned j = 0; j < COUNT(lengths); ++j) {
            unsigned n = lengths[j];
            packet p = request(a, n, 0);
            result r = {0};
            const uint8_t *v = expected(j);
            if (a->init(&p) || !stack_probe(a->seal, &p, &r))
                return 0;
            for (int cold = 1; cold >= 0; --cold) {
                memset(cipher, 0xa5, n);
                memset(mac, 0xa5, 16);
                if (a->init(&p) || !series(a->seal, &p, cold, cold ? &r.cold : &r.warm) ||
                    memcmp(cipher, v, n) || memcmp(mac, v + n, 16))
                    return 0;
            }
            printf("SEAL %s %u B coldMin=%u coldAvg=%u warmMin=%u warmAvg=%u stack=%u\r\n",
                   a->in_sram ? "RAM" : "XIP", n, (unsigned)r.cold.min, (unsigned)r.cold.avg,
                   (unsigned)r.warm.min, (unsigned)r.warm.avg, r.touched);
        }
    }
    return 1;
}
static int run(void) {
    fallback_peak = inplace_peak = 0;
    overhead = calibrate();
    printf(
        "\r\n=== 167 | RP2040 %u Hz | software AEAD seal/open | AAD=16 tag=16 | N=%u SysTick=%u ===\r\n",
        hz, REPS, overhead);
    printf("PLAQUE-256 155C | 167 open/work/private | public fixtures only\r\n");
    for (unsigned i = 0; i < COUNT(algs); i++) {
        int ok = verify_one(&algs[i], i);
        printf("VERIFY %-11s %s | code=%u B context=%u B\r\n", algs[i].name, ok ? "PASS" : "FAIL",
               algs[i].code_bytes, algs[i].ctx_bytes);
        if (!ok)
            return 0;
    }
    printf("Init excluded. RAM+B = stack watermark + work + context + SRAM code.\r\n");
    fflush(stdout);
    for (unsigned i = 0; i < COUNT(algs); i++)
        if (!bench_one(&algs[i], i)) {
            printf("Failed %s\r\n", algs[i].name);
            return 0;
        }
    report();
    if (!seal_rows()) return 0;
    unsigned peak = fallback_peak > inplace_peak ? fallback_peak : inplace_peak;
    printf("Fallback=%u B | in-place=%u B | private context=104 B outside stack\r\n",
           fallback_peak, inplace_peak);
    int ok = IMAGE_SIZE < 4096;
    for (unsigned i = 0; i < COUNT(algs); ++i) {
        for (unsigned j = 0; j < COUNT(lengths); ++j) {
            unsigned used = times[i][j].touched;
            unsigned cap = 168;
            if (!used || used > cap) ok = 0;
            if (used > peak) peak = used;
        }
    }
    printf("Peak stack=%u B | kernel=%u B | 168 B target=%s | context profile=%s\r\n",
           peak, IMAGE_SIZE, peak <= 168 ? "PASS" : "FAIL", ok ? "PASS" : "FAIL");
    return ok;
}
int main(void) {
    stdio_init_all();
    hz = clock_get_hz(clk_sys);
    for (unsigned i = 0; i < 32; i++)
        key[i] = (uint8_t)(13 * i + 7);
    for (unsigned i = 0; i < 16; i++) {
        iv[i] = (uint8_t)(29 * i + 3);
        aad[i] = (uint8_t)(7 * i + 1);
    }
    for (unsigned i = 0; i < sizeof plain; i++)
        plain[i] = (uint8_t)(31 * i + 11);
    systick_hw->csr = 0;
    systick_hw->rvr = MASK;
    systick_hw->cvr = 0;
    systick_hw->csr = 5;
    for (;;) {
        int ok = run();
        printf("167 RESULT -> %s\r\n", ok ? "PASS" : "FAIL");
        fflush(stdout);
        sleep_ms(3000);
    }
}
