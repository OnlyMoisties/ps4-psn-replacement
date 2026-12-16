// memscan (dev test) - loads into shellui next to the probe. goes through committed rw memory,
// finds every copy of sonys profile web app url (ascii + utf16) and swaps it
// for our url padded to the SAME length so the string objects dont change size. no hooks, gone on reboot
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <orbis/libkernel.h>

#ifdef SCAN_CORE
#define LOG_PATH "/data/GoldHEN/psnscan_core.log"   /* shellcore can see /data */
#else
#define LOG_PATH "/user/data/GoldHEN/psnprobe.log"
#endif
static const char FROM[] = "https://theia.dl.playstation.net/friday/?feature:enableDisplayOldOnlineId=true";
static char TO[sizeof FROM];
/* whats new (unibeam) - swap the prefix only, same length so whatever comes after still works */
static const char FROM2[] = "https://theia.dl.playstation.net/unibeam/";
static const char TO2[]   = "https://example.com/psn/whatsnew/unibeam/";
_Static_assert(sizeof FROM2 == sizeof TO2, "unibeam swap must keep the length");
#ifdef SCAN_CORE
#define SCAN_WORD "found (read-only)"
#else
#define SCAN_WORD "replaced"
#endif   /* filled at start, our url padded to same length */

static void lg(const char *fmt, ...)
{
    char msg[400], line[460];
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    int n = snprintf(line, sizeof line, "[%llu] scan: %s\n", (unsigned long long)(sceKernelGetProcessTime() / 1000), msg);
    int fd = sceKernelOpen(LOG_PATH, 0x209, 0666);
    if (fd < 0) return;
    sceKernelWrite(fd, line, (size_t)(n < (int)sizeof line ? n : (int)sizeof line - 1));
    sceKernelClose(fd);
}

/* plain + json escaped (\/) versions of each, all same length */
typedef struct { char from[140]; char to[140]; size_t len; const char *tag; } Pat;
static Pat g_pat[4]; static int g_npat;
static void add_pat(const char *from, const char *to, const char *tag, int escape)
{
    Pat *p = &g_pat[g_npat];
    size_t i, j = 0, fs = 0;
    for (i = 0; from[i]; i++) { if (escape && from[i] == '/') { p->from[j++] = '\\'; fs++; } p->from[j++] = from[i]; }
    p->from[j] = 0; p->len = j;
    size_t k = 0; j = 0;
    for (i = 0; to[i]; i++) { if (escape && to[i] == '/' && k < fs) { p->to[j++] = '\\'; k++; } p->to[j++] = to[i]; }
    p->to[j] = 0;
    if (j != p->len) { lg("pattern %s%s: length mismatch %zu/%zu - skipped", tag, escape ? " (escaped)" : "", j, p->len); return; }
    p->tag = tag; g_npat++;
}
static int scan_region(uint8_t *s, uint8_t *e, int *hitsA, int *hitsW)
{
    int found = 0;
    for (uint8_t *p = s; p + 300 <= e; p++) {
        if (p[0] != 'h' || (p[1] != 't' && p[1] != 0)) continue;
        for (int k = 0; k < g_npat; k++) {
            Pat *q = &g_pat[k]; size_t L = q->len;
            if (p[1] == 't') {
                if (memcmp(p, q->from, L)) continue;
#ifndef SCAN_CORE
                memcpy(p, q->to, L);
#endif
                (*hitsA)++; found++; lg("%s ascii copy at %p %s", q->tag, (void *)p, SCAN_WORD); p += L - 1; break;
            } else {
                size_t i = 0;
                for (; i < L; i++) if (p[2 * i] != (uint8_t)q->from[i] || p[2 * i + 1] != 0) break;
                if (i != L) continue;
#ifndef SCAN_CORE
                for (i = 0; i < L; i++) p[2 * i] = (uint8_t)q->to[i];
#endif
                (*hitsW)++; found++; lg("%s utf16 copy at %p %s", q->tag, (void *)p, SCAN_WORD); p += 2 * L - 1; break;
            }
        }
    }
    return found;
}

static void *scan_main(void *a)
{
    (void)a;
    sceKernelUsleep(2 * 1000 * 1000);
    /* same length as FROM */
    /* sony profile web app -> ours */
    const char *base = "https://example.com/profile/?feature:enableDisplayOldOnlineId=true&x=";
    size_t L = sizeof FROM - 1, bl = strlen(base);
    memcpy(TO, base, bl);
    for (size_t i = bl; i < L; i++) TO[i] = '1';
    TO[L] = 0;
    lg("start: replacing %zu-char profile URL with '%s'", L, TO);
    add_pat(FROM, TO, "profile", 0); add_pat(FROM, TO, "profile", 1);
    add_pat(FROM2, TO2, "whatsnew", 0); add_pat(FROM2, TO2, "whatsnew", 1);
    uint8_t *addr = NULL;
    int regions = 0, hitsA = 0, hitsW = 0;
    uint64_t bytes = 0;
    for (int guard = 0; guard < 20000; guard++) {
        OrbisKernelVirtualQueryInfo vi; memset(&vi, 0, sizeof vi);
        if (sceKernelVirtualQuery(addr, 1 /* next */, &vi, sizeof vi) != 0) break;
        uint8_t *s = (uint8_t *)vi.unk01, *e = (uint8_t *)vi.unk02;
        if (!e || e <= s) break;
        int prot = vi.unk04;
        if ((prot & 3) == 3 && !vi.isStack && (size_t)(e - s) <= 2048u * 1024 * 1024) {
            regions++; bytes += (uint64_t)(e - s);
            int f = scan_region(s, e, &hitsA, &hitsW);
            if (f) lg("region %p-%p prot=%#x type=%d name='%.32s' hits=%d", (void *)s, (void *)e, prot, vi.unk05, vi.name, f);
        }
        addr = e;
    }
    lg("done: %d rw regions, %llu MB scanned, %d ascii + %d utf16 copies replaced", regions, (unsigned long long)(bytes >> 20), hitsA, hitsW);
    return NULL;
}

__attribute__((visibility("default"))) int module_start(size_t argc, const void *argv)
{
    (void)argc; (void)argv;
    OrbisPthread t;
    scePthreadCreate(&t, NULL, scan_main, NULL, "psnr_memscan");
    return 0;
}
__attribute__((visibility("default"))) int module_stop(size_t argc, const void *argv) { (void)argc; (void)argv; return 0; }
