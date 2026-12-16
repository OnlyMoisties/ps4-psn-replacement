// psn keeper - sits in SceShellCore, loaded once per boot
// every time a new SceShellUI starts it gets psnprobe + psnweb + memscan loaded straight away,
// before the home screen checks if the user is signed in. shellui can only open files in its own sandbox
// so the modules get copied to /mnt/sandbox/NPXS20001_xxx/Temp/psnr/ and loaded from /Temp/psnr/<name>.prx
// marker file Temp/psnr/keeper = this shellui already has it. dashboard restart wipes Temp so
// no marker = new shellui. first run: shellui is already up without the layer
// so it gets soft reset once (dashboard only)
// max loads per boot + crash guard (3 new shelluis in 90s = stop)
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>
#include <GoldHEN.h>
#include <orbis/libkernel.h>

long orbis_syscall(long num, ...);
static char g_tdir[16] = "Temp";   /* scratch dir name */
#define SRC_DIR   "/data/GoldHEN/psnr"           /* drop folder (helper writes here later) */
#define LOG_PATH  "/data/GoldHEN/psnkeeper.log"
#define OFF_PATH  "/data/GoldHEN/psnr/off"       /* off switch - if this file exists do nothing */
#define MAX_LOADS 12

static atomic_int g_started;

static void lg(const char *fmt, ...)
{
    char msg[300], line[360];
    __builtin_va_list ap; __builtin_va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); __builtin_va_end(ap);
    int n = snprintf(line, sizeof line, "[%llu] keeper: %s\n", (unsigned long long)(sceKernelGetProcessTime() / 1000), msg);
    int fd = sceKernelOpen(LOG_PATH, 0x209, 0666);
    if (fd >= 0) { sceKernelWrite(fd, line, (size_t)n); sceKernelClose(fd); }
}
static int exists(const char *p) { OrbisKernelStat st; return sceKernelStat(p, &st) == 0; }

/* live NPXS20001_ddd sandbox (has app0 = still mounted, newest wins) */
static int find_shell_sandbox(char *out, size_t cap)
{
    int fd = sceKernelOpen("/mnt/sandbox", 0, 0);
    if (fd < 0) return 0;
    char buf[4096]; int best = -1, n;
    while ((n = sceKernelGetdents(fd, buf, sizeof buf)) > 0) {
        for (int off = 0; off + 8 <= n;) {
            uint16_t reclen; memcpy(&reclen, buf + off + 4, 2);
            unsigned namelen = (unsigned char)buf[off + 7];
            if (reclen < 9 || off + reclen > n || namelen + 8u >= reclen) break;
            const char *name = buf + off + 8;
            if (namelen == 13 && !memcmp(name, "NPXS20001_", 10) && name[10] >= '0' && name[10] <= '9' &&
                name[11] >= '0' && name[11] <= '9' && name[12] >= '0' && name[12] <= '9') {
                int num = (name[10] - '0') * 100 + (name[11] - '0') * 10 + (name[12] - '0');
                char probe[64]; snprintf(probe, sizeof probe, "/mnt/sandbox/%.13s/app0", name);
                if (num > best && exists(probe)) { best = num; snprintf(out, cap, "/mnt/sandbox/%.13s", name); }
            }
            off += reclen;
        }
    }
    sceKernelClose(fd);
    return best >= 0;
}

static int copy_file(const char *from, const char *to)
{
    int in = sceKernelOpen(from, 0, 0); if (in < 0) return 0;
    int out = sceKernelOpen(to, 0x601, 0777); if (out < 0) { sceKernelClose(in); return 0; }
    static unsigned char buf[0x40000];
    int ok = 1;
    for (;;) {
        int r = sceKernelRead(in, buf, sizeof buf);
        if (r < 0) { ok = 0; break; }
        if (r == 0) break;
        for (int d = 0; d < r;) { int w = sceKernelWrite(out, buf + d, r - d); if (w <= 0) { ok = 0; break; } d += w; }
        if (!ok) break;
    }
    sceKernelClose(in); sceKernelClose(out);
    if (!ok) sceKernelUnlink(to);
    return ok;
}

static int load_into_ui(const char *sandboxPath, const char *name)
{
    struct proc_prx_load req; memset(&req, 0, sizeof req);
    snprintf(req.process_name, sizeof req.process_name, "SceShellUI");
    snprintf(req.prx_path, sizeof req.prx_path, "/%s/psnr/%s", g_tdir, name);
    req.res = ~0ULL;
    int rc = sys_sdk_cmd(GOLDHEN_SDK_CMD_PROCESS_PRX_LOAD, &req);
    lg("load %s (%s) rc=%d handle=%#llx", name, sandboxPath, rc, (unsigned long long)req.res);
    return rc >= 0 && req.res && req.res <= 0x7fffffff;
}

/* copy one module into the sandbox with a new name each time (reload = new file) */
static int stage(const char *sb, const char *src, const char *dstName)
{
    char from[160], to[200];
    snprintf(from, sizeof from, "%s/%s", SRC_DIR, src);
    snprintf(to, sizeof to, "%s/%s/psnr", sb, g_tdir); sceKernelMkdir(to, 0777);   /* might be wiped */
    snprintf(to, sizeof to, "%s/%s/psnr/%s", sb, g_tdir, dstName);
    if (!copy_file(from, to)) { lg("stage %s -> %s FAILED", from, to); return 0; }
    return 1;
}

/* probe heartbeat hb.txt "<pid> <n>" every sec, alive if it changed in last 3s */
static char g_hbLast[64]; static uint64_t g_hbAt;
static int hb_alive(uint64_t now)
{
    char t[64] = { 0 }; int fd = sceKernelOpen(SRC_DIR "/hb.txt", 0, 0);
    if (fd >= 0) { int n = sceKernelRead(fd, t, sizeof t - 1); sceKernelClose(fd); if (n > 0) t[n] = 0; }
    if (t[0] && strcmp(t, g_hbLast)) { snprintf(g_hbLast, sizeof g_hbLast, "%s", t); g_hbAt = now; }
    return g_hbAt && now - g_hbAt < 3000;
}
static void *keeper_main(void *arg)
{
    (void)arg;
    char sb[64] = "";
    int loads = 0, first = 1, gen = 0;
    uint64_t recent[3] = { 0, 0, 0 };   /* last 3 new shelluis, for the crash loop guard */
    uint64_t scanAt = 0; char scanSb[64] = "", scanName[32] = "";
    lg("start");
    for (;;) {
        sceKernelUsleep(250 * 1000);
        if (exists(OFF_PATH)) { sceKernelUsleep(2 * 1000 * 1000); continue; }
        uint64_t now = sceKernelGetProcessTime() / 1000;
        if (scanAt && now >= scanAt) {   /* memscan goes last, needs urlconfig in memory first */
            scanAt = 0;
            char sbNow[64];
            /* dashboard wipes Temp ~11s after start so copy it again right before loading */
            if (find_shell_sandbox(sbNow, sizeof sbNow) && !strcmp(sbNow, scanSb) && stage(scanSb, "memscan.prx", scanName)) load_into_ui(scanSb, scanName);
        }
        if (!find_shell_sandbox(sb, sizeof sb)) continue;
        char tmp[120], marker[140];
        /* Temp on 9.00+, 5.05 doesnt have it so system_tmp */
        snprintf(tmp, sizeof tmp, "%s/Temp", sb);
        if (exists(tmp)) snprintf(g_tdir, sizeof g_tdir, "Temp");
        else { snprintf(tmp, sizeof tmp, "%s/system_tmp", sb); if (!exists(tmp)) continue; snprintf(g_tdir, sizeof g_tdir, "system_tmp"); }
        snprintf(marker, sizeof marker, "%s/%s/psnr/keeper", sb, g_tdir);
        if (exists(marker)) { first = 0; continue; }      /* already loaded in this one */
        if (!first && hb_alive(now)) {                    /* marker gone but probe still alive = dashboard cleaning its Temp (~11s in),
                                                           * not a new dashboard. put it back */
            char d2[140]; snprintf(d2, sizeof d2, "%s/%s/psnr", sb, g_tdir); sceKernelMkdir(d2, 0777);
            int mf2 = sceKernelOpen(marker, 0x601, 0666); if (mf2 >= 0) { sceKernelWrite(mf2, "keeper\n", 7); sceKernelClose(mf2); }
            continue;
        }

        char dir[140]; snprintf(dir, sizeof dir, "%s/%s/psnr", sb, g_tdir);
        sceKernelMkdir(dir, 0777);
        if (first) {   /* dashboard was already up - dont reset it (shows CE-36329-3), just load into it.
                        * psnweb sends the signed in notice so the home screen redraws */
            first = 0;
            lg("dashboard already running -> loading into it (no reset)");
        }
        if (loads >= MAX_LOADS) { lg("max loads reached - stopped"); sceKernelUsleep(60 * 1000 * 1000); continue; }
        recent[0] = recent[1]; recent[1] = recent[2]; recent[2] = now;
        if (recent[0] && now - recent[0] < 90000) { lg("3 dashboard starts within 90 s - stopped (crash guard)"); loads = MAX_LOADS; continue; }

        gen++;
        char np[32], nw[32], ns[32];
        snprintf(np, sizeof np, "k_probe%d.prx", gen); snprintf(nw, sizeof nw, "k_web%d.prx", gen); snprintf(ns, sizeof ns, "k_scan%d.prx", gen);
        int mf = sceKernelOpen(marker, 0x601, 0666); if (mf >= 0) { sceKernelWrite(mf, "keeper\n", 7); sceKernelClose(mf); }
        lg("new dashboard %s -> loading the PSN layer (gen %d)", sb, gen);
        if (stage(sb, "psnprobe.prx", np) && load_into_ui(sb, np)) loads++;
        if (stage(sb, "psnweb.prx", nw)) load_into_ui(sb, nw);
        snprintf(scanSb, sizeof scanSb, "%s", sb); snprintf(scanName, sizeof scanName, "%s", ns); scanAt = now + 25000;
    }
    return NULL;
}

__attribute__((visibility("default"))) int module_start(size_t argc, const void *argv)
{
    (void)argc; (void)argv;
    if (atomic_exchange(&g_started, 1)) return 0;
    sceKernelMkdir(SRC_DIR, 0777);
    int lk = sceKernelOpen(SRC_DIR "/keeper.lock", 0x201, 0666);      /* one keeper per shellcore = per boot */
    if (lk < 0 || orbis_syscall(131, lk, 2 | 4) != 0) { lg("already running - this copy stays idle"); return 0; }   /* LOCK_EX|LOCK_NB */
    OrbisPthread t;
    scePthreadCreate(&t, NULL, keeper_main, NULL, "psnr_psnkeeper");
    return 0;
}
__attribute__((visibility("default"))) int module_stop(size_t argc, const void *argv) { (void)argc; (void)argv; return 0; }
