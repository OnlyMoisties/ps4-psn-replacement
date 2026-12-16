// js bundle dumper (research) - loads into shellui. the react native apps (friends NPXS24000, party NPXS24005)
// are encrypted on disk but sit decrypted in memory once loaded. walks rw memory, finds
// each bundle by the metro start marker and saves it to /user/data/GoldHEN/jsdump/. read only
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <orbis/libkernel.h>

#define LOG_PATH "/user/data/GoldHEN/psnprobe.log"
#define OUT_DIR  "/user/data/GoldHEN/jsdump"
static const char MARK[] = "__BUNDLE_START_TIME__";
#define MAXLEN (8u * 1024 * 1024)

static void lg(const char *fmt, ...)
{
    char msg[400], line[460];
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    int n = snprintf(line, sizeof line, "[%llu] js: %s\n", (unsigned long long)(sceKernelGetProcessTime() / 1000), msg);
    int fd = sceKernelOpen(LOG_PATH, 0x209, 0666);
    if (fd < 0) return;
    sceKernelWrite(fd, line, (size_t)(n < (int)sizeof line ? n : (int)sizeof line - 1));
    sceKernelClose(fd);
}

static int g_dumps;
static uint32_t g_seen[32];   /* hashes of what we already saved */
static uint32_t fp(const uint8_t *p, size_t n, int wide)
{
    uint32_t h = 2166136261u ^ (uint32_t)n ^ (uint32_t)wide;
    for (size_t i = 0; i < n && i < 4096; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
static int write_file(const char *path, const uint8_t *p, size_t n)
{
    int fd = sceKernelOpen(path, 0x601, 0666);
    if (fd < 0) return 0;
    size_t done = 0;
    while (done < n) { int w = (int)sceKernelWrite(fd, p + done, n - done); if (w <= 0) break; done += (size_t)w; }
    sceKernelClose(fd);
    return done == n;
}

/* bundle starts at "var __BUNDLE_START_TIME__", go back to line start and read to the NUL */
static void take(uint8_t *s, uint8_t *e, uint8_t *hit, int wide)
{
    if (g_dumps >= 12) return;
    uint8_t *start = hit;
    size_t step = wide ? 2 : 1;
    for (int k = 0; k < 64 && start - step >= s; k++) {
        uint8_t c = *(start - step);
        if (c == '\n' || c == 0 || c == ';' ) break;
        start -= step;
    }
    uint8_t *end = hit;
    while (end + step <= e && (size_t)(end - start) < MAXLEN) {
        if (!wide && *end == 0) break;
        if (wide && end[0] == 0 && end[1] == 0) break;
        end += step;
    }
    size_t n = (size_t)(end - start);
    if (n < 64 * 1024) { lg("skip small hit at %p (%zu bytes, wide=%d)", (void *)hit, n, wide); return; }
    uint32_t f = fp(start, n, wide);
    for (int i = 0; i < g_dumps; i++) if (g_seen[i] == f) return;
    g_seen[g_dumps] = f;
    char path[96]; snprintf(path, sizeof path, OUT_DIR "/bundle_%02d_%s.js%s", g_dumps, wide ? "u16" : "u8", wide ? ".utf16" : "");
    int ok = write_file(path, start, n);
    lg("dumped %zu bytes from %p (wide=%d) -> %s %s", n, (void *)start, wide, path, ok ? "ok" : "WRITE FAILED");
    g_dumps++;
}

static void scan_region(uint8_t *s, uint8_t *e)
{
    const size_t L = sizeof MARK - 1;
    for (uint8_t *p = s; p + 2 * L <= e; p++) {
        if (p[0] != '_' || (p[1] != '_' && p[1] != 0)) continue;
        if (p[1] == '_' && !memcmp(p, MARK, L)) { take(s, e, p, 0); p += L; continue; }
        if (p[1] == 0) {
            size_t i = 0;
            for (; i < L; i++) if (p[2 * i] != (uint8_t)MARK[i] || p[2 * i + 1] != 0) break;
            if (i == L) { take(s, e, p, 1); p += 2 * L; }
        }
    }
}

static void *dump_main(void *a)
{
    (void)a;
    sceKernelUsleep(1000 * 1000);
    sceKernelMkdir(OUT_DIR, 0777);
    lg("start: looking for decrypted React Native bundles");
    uint8_t *addr = NULL;
    int regions = 0; uint64_t bytes = 0;
    for (int guard = 0; guard < 20000; guard++) {
        OrbisKernelVirtualQueryInfo vi; memset(&vi, 0, sizeof vi);
        if (sceKernelVirtualQuery(addr, 1, &vi, sizeof vi) != 0) break;
        uint8_t *s = (uint8_t *)vi.unk01, *e = (uint8_t *)vi.unk02;
        if (!e || e <= s) break;
        if ((vi.unk04 & 3) == 3 && !vi.isStack && (size_t)(e - s) <= 2048u * 1024 * 1024) { regions++; bytes += (uint64_t)(e - s); scan_region(s, e); }
        addr = e;
    }
    lg("done: %d regions, %llu MB scanned, %d bundles dumped", regions, (unsigned long long)(bytes >> 20), g_dumps);
    return NULL;
}

__attribute__((visibility("default"))) int module_start(size_t argc, const void *argv)
{
    (void)argc; (void)argv;
    OrbisPthread t;
    scePthreadCreate(&t, NULL, dump_main, NULL, "psnr_jsdump");
    return 0;
}
__attribute__((visibility("default"))) int module_stop(size_t argc, const void *argv) { (void)argc; (void)argv; return 0; }
