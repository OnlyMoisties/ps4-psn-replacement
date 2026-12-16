// psnr psn probe - loads into SceShellUI (dev console only, nothing saved, reboot clears it)
// first step of running sonys own friends/profile/party ui off psnr:
//   - tell the system ui we're signed in to psn (our name + account id)
//   - log every psn web api request the ui makes
// hooks go in with goldhens process write (no mprotect/mmap). trampolines are in a reserved block in
// our own .text. if the first bytes of a target cant be relocated safely it gets skipped
// log: /user/data/GoldHEN/psnprobe.log   off switches: psnprobe.off (do nothing), psnprobe.nofake (log only)
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <orbis/libkernel.h>
#include <GoldHEN.h>
#include <HDE64.h>

#if defined(DAEMON_MODE) || defined(CORE_MODE) || defined(TRACE_CORE)
#define UD "/data"                                     /* daemons see storage as /data */
#else
#define UD "/user/data"                                /* shellui sees /user/data */
#endif
#if defined(DAEMON_MODE)
#define LOG_PATH   "/data/GoldHEN/psnparty.log"
#elif defined(CORE_MODE) || defined(TRACE_CORE)
#define LOG_PATH   "/data/GoldHEN/psncore.log"          /* shellcore sees /data */
#else
#define LOG_PATH   "/user/data/GoldHEN/psnprobe.log"
#endif
#define OFF_PATH   UD "/GoldHEN/psnprobe.off"
#define NOFAKE     UD "/GoldHEN/psnprobe.nofake"
#define NAME_PATH  UD "/GoldHEN/plugins/psnr_name.txt"
#define FAKE_ACCOUNT 0x5053524E00000001ULL   /* test id */
#define EXPORT __attribute__((visibility("default")))

#ifndef POOL_SLOTS
#define POOL_SLOTS 64
#endif
extern unsigned char xp_tramp_pool[];         /* pool.S = POOL_SLOTS x 128 bytes of int3 in .text */
static atomic_int g_started;
static int g_fake = 1;
static char g_name[17] = "PsnUser";
static atomic_uint g_logBytes;

long orbis_syscall(long num, ...);
static void lg(const char *fmt, ...)
{
    /* roll at 2mb, keep one .old */
    if (atomic_load(&g_logBytes) > 2u * 1024 * 1024) {
        static atomic_int rolling;
        if (!atomic_exchange(&rolling, 1)) {
            sceKernelUnlink(LOG_PATH ".old");
            orbis_syscall(128, LOG_PATH, LOG_PATH ".old");   /* rename */
            atomic_store(&g_logBytes, 0);
            atomic_store(&rolling, 0);
        } else return;
    }
    char msg[600], line[660];
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    int n = snprintf(line, sizeof line, "[%llu] %s\n", (unsigned long long)(sceKernelGetProcessTime() / 1000), msg);
    if (n <= 0) return;
    if (n > (int)sizeof line - 1) n = sizeof line - 1;
    int fd = sceKernelOpen(LOG_PATH, 0x209, 0666);   /* WRONLY|APPEND|CREAT */
    if (fd < 0) return;
    sceKernelWrite(fd, line, (size_t)n);
    sceKernelClose(fd);
    atomic_fetch_add(&g_logBytes, (unsigned)n);
}
static int exists(const char *p) { OrbisKernelStat st; return sceKernelStat(p, &st) == 0; }
/* only ONE local user is the psnr user (/data/GoldHEN/psnprobe.user, defaults to whoever is signed in
 * when it loads). everything fake is only for that user, other users get sonys normal signed out answers */
#define LINKED_USER_PATH UD "/GoldHEN/psnprobe.user"
extern int sceUserServiceGetForegroundUser(int *);
static int g_linkedUser = -1;
static int is_linked(int user) { return g_linkedUser == -1 || user == g_linkedUser; }
static void load_linked_user(void)
{
    char b[32] = { 0 }; int fd = sceKernelOpen(LINKED_USER_PATH, 0, 0);
    if (fd >= 0) { int n = (int)sceKernelRead(fd, b, sizeof b - 1); sceKernelClose(fd); if (n > 0) { b[n] = 0; g_linkedUser = (int)strtoul(b, NULL, 0); } }
    if (g_linkedUser == -1 || g_linkedUser == 0) {
        int u = -1;
        if (sceUserServiceGetForegroundUser(&u) == 0 && u != -1 && u != 0) {
            g_linkedUser = u;
            char t[32]; int n = snprintf(t, sizeof t, "%#x\n", u);
            int wf = sceKernelOpen(LINKED_USER_PATH, 0x601, 0666); if (wf >= 0) { sceKernelWrite(wf, t, (size_t)n); sceKernelClose(wf); }
        }
    }
}
static void hex(const unsigned char *p, int n, char *out) { for (int i = 0; i < n; i++) sprintf(out + i * 3, "%02x ", p[i]); }

/* ---- hook installer ---- */
static int kwrite(void *addr, const void *data, uint64_t len)
{
    struct proc_rw rw;
    rw.address = (uint64_t)addr; rw.data = (void *)data; rw.length = len; rw.write_flags = 1;
    int rc = sys_sdk_proc_rw(&rw);
    return rc == 0 && memcmp(addr, data, len) == 0;     /* read back to check */
}
static void make_jmp(unsigned char *b, uint64_t dest) { b[0] = 0xff; b[1] = 0x25; b[2] = b[3] = b[4] = b[5] = 0; memcpy(b + 6, &dest, 8); }

/* ---- hook registry - lets a newer copy take over the hooks in a running process, no reboot needed ----
 * first copy saves target -> (sony original trampoline, current hook). newer copy finds it via a per process
 * file (pid + main image addr so an old file from a dead process never matches), points the hooks at its own
 * code and keeps calling sonys original. generation counter tells the old copy's threads to stop.
 * one registry per module kind */
#if defined(DAEMON_MODE)
#define REG_KIND "daemon"
#elif defined(TOPMENU_MODE)
#define REG_KIND "topmenu"
#elif defined(MONO_MODE)
#define REG_KIND "web"
#elif defined(CORE_MODE) || defined(TRACE_MODE) || defined(MTRACE_MODE) || defined(HTTP_MODE) || defined(MDIS_MODE)
#define REG_KIND "dev"
#else
#define REG_KIND "probe"
#endif
#define REG_MAX 400
typedef struct { uint64_t target, tramp, hook; } RegEnt;
typedef struct { uint64_t magic; volatile int gen; volatile int booted; int n; RegEnt e[REG_MAX]; } HookReg;
static HookReg g_regStore, *g_reg; static int g_myGen;
static uint64_t proc_key(void)
{
    OrbisKernelModule mods[8]; size_t n = 0;
    if (sceKernelGetModuleList(mods, 8, &n) != 0 || !n) return 0;
    OrbisKernelModuleInfo mi; memset(&mi, 0, sizeof mi); mi.size = sizeof mi;
    return sceKernelGetModuleInfo(mods[0], &mi) == 0 && mi.segmentCount ? (uint64_t)mi.segmentInfo[0].address : 0;
}
static void reg_init(void)
{
    if (g_reg) return;
    char path[128]; unsigned pid = (unsigned)orbis_syscall(20); uint64_t key = proc_key();
    snprintf(path, sizeof path, UD "/GoldHEN/psnr/hookreg_%s_%u.txt", REG_KIND, pid);
    int fd = sceKernelOpen(path, 0, 0);
    if (fd >= 0) {
        char b[80] = {0}; sceKernelRead(fd, b, sizeof b - 1); sceKernelClose(fd);
        unsigned long long k = 0, a = 0;
        if (sscanf(b, "%llx %llx", &k, &a) == 2 && k == key && key && a) {
            HookReg *r = (HookReg *)(uintptr_t)a;
            if (r->magic == 0x5053524e48524547ull) { g_reg = r; g_myGen = ++r->gen; lg("HOTRELOAD %s: newer copy (generation %d) takes over %d hooks", REG_KIND, g_myGen, r->n); return; }
        }
    }
    g_reg = &g_regStore; g_reg->magic = 0x5053524e48524547ull; g_reg->gen = g_myGen = 1;
    sceKernelMkdir(UD "/GoldHEN/psnr", 0777);
    fd = sceKernelOpen(path, 0x601, 0666);
    if (fd >= 0) { char b[80]; int l = snprintf(b, sizeof b, "%llx %llx\n", (unsigned long long)key, (unsigned long long)(uintptr_t)g_reg); sceKernelWrite(fd, b, (size_t)l); sceKernelClose(fd); }
}
static RegEnt *reg_find(const void *target)
{
    if (!g_reg) return NULL;
    for (int i = 0; i < g_reg->n; i++) if (g_reg->e[i].target == (uint64_t)(uintptr_t)target) return &g_reg->e[i];
    return NULL;
}
static int retired(void) { return g_reg && g_reg->gen != g_myGen; }   /* newer copy took over, stop */
static int g_poolUsed;
static int install(const char *name, void *target, void *hook, void **orig)
{
    if (!target) { lg("hook %s: not found", name); return 0; }
    const unsigned char *t = (const unsigned char *)target;
    /* tiny export stub "test reg,reg; jz +5; jmp REAL; mov eax,err; ret" too short to patch so hook REAL,
     * the stubs null check still runs first */
    if (t[0] == 0x48 && t[1] == 0x85 && t[3] == 0x74 && t[4] == 0x05 && t[5] == 0xe9) {
        int32_t rel; memcpy(&rel, t + 6, 4); t = t + 10 + rel; target = (void *)t;
        lg("hook %s: export is a stub -> hooking its body at %p", name, target);
    }
    char hx[3 * 32 + 1]; hex(t, 32, hx);
    lg("hook %s: entry %p bytes %s", name, target, hx);
    reg_init();
    RegEnt *re = reg_find(t);
    if (re && t[0] == 0xff && t[1] == 0x25) {   /* ours from an older copy - point it at this one, keep sonys original */
        uint64_t mine = (uint64_t)hook;
        if (!kwrite((void *)(t + 6), &mine, 8)) { lg("hook %s: FAILED replace write", name); return 0; }
        *orig = (void *)(uintptr_t)re->tramp; re->hook = mine;
        lg("hook %s: REPLACED (hot reload)", name);
        return 1;
    }
    if (t[0] == 0xff && t[1] == 0x25 && !t[2] && !t[3] && !t[4] && !t[5]) {
        /* already hooked by an older probe - chain in front (us, then that hook, then the real one) */
        uint64_t prev; memcpy(&prev, t + 6, 8);
        uint64_t mine = (uint64_t)hook;
        *orig = (void *)prev;
        if (!kwrite((void *)(t + 6), &mine, 8)) { lg("hook %s: FAILED chain write", name); return 0; }
        lg("hook %s: OK (chained in front of %#llx)", name, (unsigned long long)prev);
        return 1;
    }
    if (g_poolUsed >= POOL_SLOTS) { lg("hook %s: SKIP pool full", name); return 0; }
    unsigned char *tr = xp_tramp_pool + 128 * g_poolUsed;
    unsigned char buf[128]; memset(buf, 0xcc, sizeof buf);
    int len = 0, out = 0, fixed = 0;   /* len = bytes taken, out = bytes written to trampoline */
    while (len < 14) {
        hde64s hs; unsigned il = hde64_disasm(t + len, &hs);
        if (!il || (hs.flags & F_ERROR)) { lg("hook %s: SKIP decode error at +%d", name, len); return 0; }
        if (t[len] == 0xc3 || t[len] == 0xcc) { lg("hook %s: SKIP function too short", name); return 0; }
        if (out + 16 + 14 > (int)sizeof buf) { lg("hook %s: SKIP trampoline too big", name); return 0; }
        const unsigned char op = t[len];
        if (hs.flags & F_RELATIVE) {
            /* branch - rewrite with absolute target */
            int64_t rel = (hs.flags & F_IMM8) ? (int8_t)hs.imm.imm8 : (int32_t)hs.imm.imm32;
            int64_t dst = (int64_t)(uintptr_t)(t + len + il) + rel;
            if (dst > (int64_t)(uintptr_t)t && dst < (int64_t)(uintptr_t)(t + 14)) { lg("hook %s: SKIP branch into patched bytes at +%d", name, len); return 0; }
            if (op >= 0x70 && op <= 0x7f && il == 2) {               /* short jcc -> inverted jcc over an abs jmp */
                buf[out++] = (unsigned char)(op ^ 1); buf[out++] = 14; make_jmp(buf + out, (uint64_t)dst); out += 14;
            } else if (op == 0x0f && il == 6 && t[len + 1] >= 0x80 && t[len + 1] <= 0x8f) {   /* near jcc */
                buf[out++] = (unsigned char)(0x70 | ((t[len + 1] & 0x0f) ^ 1)); buf[out++] = 14; make_jmp(buf + out, (uint64_t)dst); out += 14;
            } else if ((op == 0xeb && il == 2) || (op == 0xe9 && il == 5)) { make_jmp(buf + out, (uint64_t)dst); out += 14; }
            else if (op == 0xe8 && il == 5) {                         /* call rel32 -> call [rip+2]; jmp +8; dq dst */
                buf[out++] = 0xff; buf[out++] = 0x15; buf[out++] = 2; buf[out++] = 0; buf[out++] = 0; buf[out++] = 0;
                buf[out++] = 0xeb; buf[out++] = 8; uint64_t a = (uint64_t)dst; memcpy(buf + out, &a, 8); out += 8;
            }
            else { lg("hook %s: SKIP relative op %02x at +%d", name, op, len); return 0; }
            fixed++; len += (int)il; continue;
        }
        memcpy(buf + out, t + len, il);
        if ((hs.flags & F_MODRM) && hs.modrm_mod == 0 && hs.modrm_rm == 5) {
            /* rip relative - same target, new disp from the trampoline */
            int imm = (hs.flags & F_IMM64) ? 8 : (hs.flags & F_IMM32) ? 4 : (hs.flags & F_IMM16) ? 2 : (hs.flags & F_IMM8) ? 1 : 0;
            int doff = (int)il - imm - 4;
            int32_t d; memcpy(&d, t + len + doff, 4);
            int64_t abs = (int64_t)(uintptr_t)(t + len + il) + d;
            int64_t nd = abs - (int64_t)(uintptr_t)(tr + out + il);
            if (doff >= 1 && nd != (int32_t)nd && il == 7 && (t[len] & 0xf8) == 0x48 && (t[len + 1] == 0x8b || t[len + 1] == 0x8d)) {
                /* target too far (>2gb from our pool, like a daemon eboot): mov/lea r64,[rip+d] ->
                 * movabs r64, abs (+ mov r64,[r64] for loads) */
                int reg = (((t[len] >> 2) & 1) << 3) | ((t[len + 2] >> 3) & 7);
                buf[out++] = (unsigned char)(0x48 | (reg >> 3)); buf[out++] = (unsigned char)(0xb8 + (reg & 7));
                uint64_t a = (uint64_t)abs; memcpy(buf + out, &a, 8); out += 8;
                if (t[len + 1] == 0x8b) {
                    buf[out++] = (unsigned char)(0x48 | ((reg >> 3) << 2) | (reg >> 3)); buf[out++] = 0x8b;
                    if ((reg & 7) == 4) { buf[out++] = (unsigned char)(0x04 | ((reg & 7) << 3)); buf[out++] = 0x24; }
                    else if ((reg & 7) == 5) { buf[out++] = (unsigned char)(0x45 | ((reg & 7) << 3)); buf[out++] = 0; }
                    else buf[out++] = (unsigned char)(((reg & 7) << 3) | (reg & 7));
                }
                fixed++; len += (int)il; continue;
            }
            if (doff < 1 || nd != (int32_t)nd) { lg("hook %s: SKIP rip-relative out of range at +%d", name, len); return 0; }
            int32_t n32 = (int32_t)nd; memcpy(buf + out + doff, &n32, 4);
            fixed++;
        }
        out += (int)il; len += (int)il;
    }
    if (fixed) lg("hook %s: %d operand(s) relocated", name, fixed);
    make_jmp(buf + out, (uint64_t)(t + len));
    if (!kwrite(tr, buf, (uint64_t)(out + 14))) { lg("hook %s: SKIP trampoline write failed", name); return 0; }
    g_poolUsed++;
    *orig = tr;
    unsigned char jmp[14]; make_jmp(jmp, (uint64_t)hook);
    if (!kwrite(target, jmp, 14)) { lg("hook %s: FAILED entry write (orig untouched?)", name); return 0; }
    lg("hook %s: OK (%d bytes moved)", name, len);
    if (g_reg && g_reg->n < REG_MAX) g_reg->e[g_reg->n++] = (RegEnt){ (uint64_t)(uintptr_t)target, (uint64_t)(uintptr_t)tr, (uint64_t)hook };
    return 1;
}

#if defined(TRACE_MODE) || defined(MTRACE_MODE)
static int emit_u8(unsigned char *b, int o, int v) { b[o] = (unsigned char)v; return o + 1; }
static int emit_bytes(unsigned char *b, int o, const char *s, int n) { memcpy(b + o, s, (size_t)n); return o + n; }
static int emit_imm32(unsigned char *b, int o, uint32_t v) { memcpy(b + o, &v, 4); return o + 4; }
static int emit_imm64(unsigned char *b, int o, uint64_t v) { memcpy(b + o, &v, 8); return o + 8; }
#endif
/* ---- sign in (libSceNpManager) ---- */
typedef struct { char data[16]; char term; char dummy[3]; } NpOnlineId;
static int (*o_signin)(int, int *);
static int (*o_acct)(int, uint64_t *);
static int (*o_oidSdk)(int, NpOnlineId *);
static int (*o_oidInt)(int, NpOnlineId *);
static atomic_int c_signin, c_acct, c_oid;

static int g_lastUser = -1;
static int h_signin(int user, int *state)
{
    if (user != -1 && user != 0) g_lastUser = user;
    int rc = o_signin(user, state);
    int real = state ? *state : -1;
    if (g_fake && state && is_linked(user)) { *state = 3; rc = 0; }          /* SIGNED_IN */
    if (atomic_fetch_add(&c_signin, 1) < 40) lg("GetSigninState user=%#x real_rc=%#x real_state=%d -> %d", user, rc, real, state ? *state : -1);
    return rc;
}
static uint64_t my_acct(void);
static int is_my_acct(uint64_t a);
static uint64_t psnr_acct(void) { uint64_t a = my_acct(); return a == FAKE_ACCOUNT ? 0 : a; }   /* linked users psnr account id, 0 = dont know yet */
static int h_acct(int user, uint64_t *id)
{
    int rc = o_acct(user, id);
    int n = atomic_fetch_add(&c_acct, 1);
    if (g_fake && id && is_linked(user)) {   /* one account id per psnr user on every console, never the consoles own psn id */
        uint64_t x = psnr_acct();
        if (x) { if (n < 40 || *id != x) { if (n < 40) lg("GetAccountId user=%#x real_rc=%#x real=%#llx -> PsnR %llu", user, rc, id ? (unsigned long long)*id : 0ULL, (unsigned long long)x); } *id = x; return 0; }
        if (rc < 0 || !*id) { *id = my_acct(); if (n < 40) lg("GetAccountId user=%#x real_rc=%#x -> %llu", user, rc, (unsigned long long)*id); return 0; }
    }
    if (n < 40) lg("GetAccountId user=%#x rc=%#x id=%#llx", user, rc, id ? (unsigned long long)*id : 0ULL);
    return rc;
}
static int fake_oid(const char *which, int user, NpOnlineId *o, int rc)
{
    int n = atomic_fetch_add(&c_oid, 1);
    if (g_fake && o && is_linked(user)) {   /* always the psnr name so sonys "is this me" checks match the profile links */
        if (n < 40) lg("%s user=%#x real_rc=%#x real='%.16s' -> '%s'", which, user, rc, o->data, g_name);
        memset(o, 0, sizeof *o); size_t k = strlen(g_name); memcpy(o->data, g_name, k > 16 ? 16 : k);
        return 0;
    }
    if (n < 40) lg("%s user=%#x rc=%#x id='%.16s'", which, user, rc, o ? o->data : "");
    return rc;
}
/* country / dob - a user that never had psn has none and sonys apps stop
 * (friends on 9.00: NP-34998-3 after GetAccountCountryA = 0x80559b0c). linked user gets fill ins */
static int (*o_cntry)(int, char *);
static int h_cntry(int user, char *c)
{
    int rc = o_cntry(user, c);
    if (g_fake && c && is_linked(user) && rc < 0) { memset(c, 0, 4); c[0] = 'g'; c[1] = 'b'; lg("GetAccountCountry user=%#x real_rc=%#x -> 'gb'", user, rc); return 0; }
    return rc;
}
typedef struct { uint16_t year; uint8_t month, day; } NpDate;
static int (*o_dob)(int, NpDate *);
static int h_dob(int user, NpDate *d)
{
    int rc = o_dob(user, d);
    if (g_fake && d && is_linked(user) && rc < 0) { d->year = 1995; d->month = 1; d->day = 1; lg("GetAccountDateOfBirth user=%#x real_rc=%#x -> 1995-01-01", user, rc); return 0; }
    return rc;
}
/* more account bits a never-psn user is missing (Sce.Vsh.Np.Manager) */
static void fake_lang(char *l) { memset(l, 0, 16); memcpy(l, "en-GB", 5); }
static int (*o_lastlang)(int, char *);
static int h_lastlang(int user, char *l)
{
    int rc = o_lastlang(user, l);
    if (g_fake && l && is_linked(user) && rc < 0) { fake_lang(l); lg("GetLastAccountLanguage user=%#x real_rc=%#x -> en-GB", user, rc); return 0; }
    return rc;
}
static int (*o_langA)(int, int, char *);
static int h_langA(int req, int user, char *l)
{
    int rc = o_langA(req, user, l);
    if (g_fake && l && is_linked(user) && rc < 0) { fake_lang(l); lg("GetAccountLanguageA user=%#x real_rc=%#x -> en-GB", user, rc); return 0; }
    return rc;
}
static int (*o_acctype)(int, int *);
static int h_acctype(int user, int *t)
{
    int rc = o_acctype(user, t);
    if (g_fake && t && is_linked(user) && (rc < 0 || (*t != 5 && *t != 4))) { lg("GetAccountType user=%#x real_rc=%#x real=%d -> 5 (PSN account)", user, rc, rc < 0 ? -1 : *t); *t = 5; return 0; }
    return rc;
}
static int (*o_npenv)(int, char *);
static int h_npenv(int user, char *e)
{
    int rc = o_npenv(user, e);
    if (g_fake && e && is_linked(user) && rc < 0) { memset(e, 0, 24); memcpy(e, "np", 2); lg("GetAccountNpEnv user=%#x real_rc=%#x -> np", user, rc); return 0; }
    return rc;
}
static int (*o_uidacct)(uint64_t, int *);
static int h_uidacct(uint64_t acct, int *u)
{
    int rc = o_uidacct(acct, u);
    if (g_fake && u && rc < 0 && g_linkedUser != -1) {
        uint64_t mine = 0;
        if (acct != FAKE_ACCOUNT) o_acct(g_linkedUser, &mine);   /* linked users own id as this console has it */
        if (is_my_acct(acct) || (mine && acct == mine)) { *u = g_linkedUser; lg("GetUserIdByAccountId(%llu) real_rc=%#x -> linked user %#x", (unsigned long long)acct, rc, g_linkedUser); return 0; }
    }
    return rc;
}
static int (*o_issub)(int, uint8_t *);
static int h_issub(int user, uint8_t *b)
{
    int rc = o_issub(user, b);
    if (g_fake && b && is_linked(user) && rc < 0) { *b = 0; lg("IsSubAccount user=%#x real_rc=%#x -> no", user, rc); return 0; }
    return rc;
}
/* local user name (tiles, quick menu, user select) - psn shows the online id there so use psnr name */
static int (*o_uname)(int, char *, size_t);
static atomic_int c_uname;
static int h_uname(int user, char *name, size_t size)
{
    int rc = o_uname(user, name, size);
    if (g_fake && name && size > 1 && is_linked(user)) {
        if (atomic_fetch_add(&c_uname, 1) < 20) lg("GetUserName user=%#x real_rc=%#x real='%.16s' -> '%s'", user, rc, rc >= 0 ? name : "", g_name);
        snprintf(name, size, "%s", g_name);
        return 0;
    }
    return rc;
}
/* npid + parental control, same thing, only swapped when the real call fails */
typedef struct { NpOnlineId handle; uint8_t opt[8]; uint8_t reserved[8]; } NpId;
typedef struct { uint8_t contentRestriction, chatRestriction, ugcRestriction, pad; } NpParental;
static int (*o_npid)(int, NpId *);
static int (*o_pcflag)(int, NpParental *);
static int (*o_pcinfo)(int, int, uint8_t *, NpParental *);
static atomic_int c_misc;
static int h_npid(int user, NpId *id)
{
    int rc = o_npid(user, id);
    if (g_fake && id && is_linked(user) && rc < 0) {
        memset(id, 0, sizeof *id); size_t k = strlen(g_name); memcpy(id->handle.data, g_name, k > 16 ? 16 : k);
        if (atomic_fetch_add(&c_misc, 1) < 60) lg("GetNpIdSdk user=%#x real_rc=%#x -> fake '%s'", user, rc, g_name);
        return 0;
    }
    return rc;
}
static int h_pcflag(int user, NpParental *p)
{
    int rc = o_pcflag(user, p);
    if (g_fake && p && is_linked(user) && rc < 0) { memset(p, 0, 3); if (atomic_fetch_add(&c_misc, 1) < 60) lg("GetParentalControlFlag user=%#x real_rc=%#x -> no restrictions", user, rc); return 0; }
    return rc;
}
static int h_pcinfo(int req, int user, uint8_t *age, NpParental *p)
{
    int rc = o_pcinfo(req, user, age, p);
    if (g_fake && is_linked(user) && rc < 0) {
        if (age) *age = 30;
        if (p) memset(p, 0, 3);
        if (atomic_fetch_add(&c_misc, 1) < 60) lg("GetParentalControlInfoA req=%#x user=%#x real_rc=%#x -> age 30, no restrictions", req, user, rc);
        return 0;
    }
    return rc;
}
/* login token - users psnr psn token once the portal sends it, placeholder till then */
static char g_psnToken[200];
typedef struct { char token[256]; uint64_t expirationTime; } NpAccessToken;
static int (*o_vshtok)(int, int, NpAccessToken *);
long orbis_syscall(long num, ...);
static int h_vshtok(int req, int user, NpAccessToken *t)
{
    int rc = o_vshtok(req, user, t);
    if (g_fake && t && is_linked(user) && rc < 0) {
        struct { long long sec, usec; } tv = { 0, 0 }; orbis_syscall(116, &tv, NULL);   /* gettimeofday */
        memset(t, 0, sizeof *t);
        if (g_psnToken[0]) snprintf(t->token, sizeof t->token, "%s", g_psnToken);
        else snprintf(t->token, sizeof t->token, "psnr-%s-%llx", g_name, (unsigned long long)tv.sec);
        t->expirationTime = (uint64_t)tv.sec + 3600;
        if (atomic_fetch_add(&c_misc, 1) < 60) lg("GetVshAccessToken req=%#x user=%#x real_rc=%#x -> placeholder token, exp %llu", req, user, rc, (unsigned long long)t->expirationTime);
        return 0;
    }
    return rc;
}
/* token refresh - never call the real one (no sony), just give a new placeholder */
static int (*o_updtok)(int, int, NpAccessToken *);
static int h_updtok(int req, int user, NpAccessToken *t)
{
    if (!is_linked(user)) return (int)0x80550006;   /* other users: signed out, never talk to sony */
    if (t) {
        struct { long long sec, usec; } tv = { 0, 0 }; orbis_syscall(116, &tv, NULL);
        memset(t, 0, sizeof *t);
        if (g_psnToken[0]) snprintf(t->token, sizeof t->token, "%s", g_psnToken);
        else snprintf(t->token, sizeof t->token, "psnr-%s-%llx", g_name, (unsigned long long)tv.sec);
        t->expirationTime = (uint64_t)tv.sec + 3600;
    }
    if (atomic_fetch_add(&c_misc, 1) < 60) lg("UpdateVshAccessToken req=%#x user=%#x -> placeholder token (no Sony contact)", req, user);
    return 0;
}
/* platform auth - sonys server says firmware too old (0x80de0051) which makes the ui show
 * "update the system software". dont call the real one, just say ok */
static int (*o_pfauth)(int, int);
static int h_pfauth(int req, int updatesUserClock)
{
    (void)o_pfauth;
    if (atomic_fetch_add(&c_misc, 1) < 60) lg("PfAuth req=%#x clock=%d -> blocked, reported OK (no Sony contact)", req, updatesUserClock);
    return 0;
}
static int h_oidSdk(int user, NpOnlineId *o) { return fake_oid("GetOnlineIdSdk", user, o, o_oidSdk(user, o)); }
static int h_oidInt(int user, NpOnlineId *o) { return fake_oid("GetOnlineIdInternal", user, o, o_oidInt(user, o)); }

/* ---- requests we answer ourselves instead of psn ---- */
typedef struct { int64_t id; int used; char *body; size_t len, pos; int status; } Fake;
#define NFAKE 32
static Fake g_fakes[NFAKE];
static Fake *fake_find(int64_t id) { for (int i = 0; i < NFAKE; i++) if (g_fakes[i].used && g_fakes[i].id == id) return &g_fakes[i]; return NULL; }
static Fake *fake_new(int64_t id)
{
    for (int i = 0; i < NFAKE; i++) if (!g_fakes[i].used) { Fake *f = &g_fakes[i]; f->id = id; f->used = 1; f->body = NULL; f->len = f->pos = 0; return f; }
    return NULL;
}
static void fake_free(Fake *f) { if (f) { free(f->body); f->body = NULL; f->used = 0; } }
#define AVATAR "https://example.com/logo.png"
/* userProfile/v1 profile2 format */
static size_t build_profile(char *o, size_t cap)
{
    int n = snprintf(o, cap,
        "{\"profile\":{\"onlineId\":\"%s\",\"accountId\":\"%llu\","
        "\"avatarUrls\":[{\"size\":\"xl\",\"avatarUrl\":\"" AVATAR "\"},{\"size\":\"l\",\"avatarUrl\":\"" AVATAR "\"},{\"size\":\"m\",\"avatarUrl\":\"" AVATAR "\"},{\"size\":\"s\",\"avatarUrl\":\"" AVATAR "\"}],"
        "\"plus\":0,\"aboutMe\":\"Playing on PsnR\",\"languagesUsed\":[\"en\"],"
        "\"trophySummary\":{\"level\":1,\"progress\":0,\"earnedTrophies\":{\"platinum\":0,\"gold\":0,\"silver\":0,\"bronze\":0}},"
        "\"isOfficiallyVerified\":false,"
        "\"personalDetail\":{\"firstName\":\"PsnR\",\"lastName\":\"Net\",\"profilePictureUrls\":[{\"size\":\"xl\",\"profilePictureUrl\":\"" AVATAR "\"}]},"
        "\"primaryOnlineStatus\":\"online\",\"presences\":[{\"onlineStatus\":\"online\",\"hasBroadcastData\":false}],"
        "\"friendRelation\":\"no\",\"blocking\":false,\"following\":false,\"followerCount\":0,\"mutualFriendsCount\":0}}",
        g_name, (unsigned long long)FAKE_ACCOUNT);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}
/* ---- answers from the portal (GET /api/answers, every 60s) ---- */
static atomic_flag g_srvLock = ATOMIC_FLAG_INIT;
static char *g_srvAns, *g_srvIds;            /* under g_srvLock, swapped whole each refresh */
static void srv_lock(void) { while (atomic_flag_test_and_set(&g_srvLock)) sceKernelUsleep(50); }
static void srv_unlock(void) { atomic_flag_clear(&g_srvLock); }
/* pattern matches a PREFIX of key, '*' = anything */
static int pmatch(const char *p, const char *k)
{
    for (; *p; p++, k++) {
        if (*p == '*') { p++; if (!*p) return 1; for (; *k; k++) if (pmatch(p, k)) return 1; return 0; }
        if (!*k || *p != *k) return 0;
    }
    return 1;
}
/* first rule that matches key, returns malloc'd copy of its json */
static char *rules_find(const char *text, const char *key, size_t *len)
{
    const char *ln = text;
    while (ln && *ln) {
        const char *nx = strchr(ln, '\n');
        size_t ll = nx ? (size_t)(nx - ln) : strlen(ln);
        if (ll >= 4 && !strncmp(ln, "#IDS", 4)) break;
        const char *tab = memchr(ln, '\t', ll);
        if (ln[0] != '#' && tab) {
            char pat[400]; size_t pl = (size_t)(tab - ln); if (pl >= sizeof pat) pl = sizeof pat - 1;
            memcpy(pat, ln, pl); pat[pl] = 0;
            if (pl && pmatch(pat, key)) {
                const char *js = tab + 1; size_t jl = ll - (size_t)(js - ln);
                if (jl && js[jl - 1] == '\r') jl--;
                char *out = malloc(jl + 1);
                if (out) { memcpy(out, js, jl); out[jl] = 0; *len = jl; }
                return out;
            }
        }
        ln = nx ? nx + 1 : NULL;
    }
    return NULL;
}
/* answers file /user/data/GoldHEN/psnanswers.txt, one per line "<group><path prefix><TAB><json>".
 * '#' lines are comments. built in profile2 answer is used if nothing matches */
#define ANSWERS_PATH UD "/GoldHEN/psnanswers.txt"
static char *answer_for(const char *grp, const char *path, size_t *len)
{
    char key[600]; snprintf(key, sizeof key, "%s%s", grp ? grp : "", path ? path : "");
    srv_lock();
    char *sa = g_srvAns ? rules_find(g_srvAns, key, len) : NULL;
    srv_unlock();
    if (sa) return sa;
    int fd = sceKernelOpen(ANSWERS_PATH, 0, 0);
    if (fd >= 0) {
        {   /* no stat (layout differs per fw), read in chunks up to 1mb */
            const size_t cap = 1024 * 1024;
            char *buf = malloc(cap + 1);
            int n = 0;
            while (buf && (size_t)n < cap) { int r = (int)sceKernelRead(fd, buf + n, cap - (size_t)n); if (r <= 0) break; n += r; }
            sceKernelClose(fd); fd = -1;
            static atomic_int c_ans;
            if (atomic_fetch_add(&c_ans, 1) < 3) lg("answers file: %d bytes read", n);
            if (buf && n > 0) {
                buf[n] = 0;
                for (char *ln = buf; ln && *ln; ) {
                    char *nx = strchr(ln, '\n'); if (nx) *nx++ = 0;
                    char *tab = strchr(ln, '\t');
                    if (ln[0] != '#' && tab) {
                        *tab = 0;
                        size_t kl = strlen(ln);
                        if (kl && pmatch(ln, key)) {
                            char *js = tab + 1; size_t jl = strlen(js);
                            if (jl && js[jl - 1] == '\r') js[--jl] = 0;
                            char *out = malloc(jl + 1);
                            if (out) { memcpy(out, js, jl + 1); *len = jl; }
                            free(buf); return out;
                        }
                    }
                    ln = nx;
                }
            }
            free(buf);
        }
        if (fd >= 0) sceKernelClose(fd);
    }
    if (grp && path && !strcmp(grp, "userProfile") && !strncmp(path, "/v1/users/me/profile2", 21)) {
        char *out = malloc(1536);
        size_t l = out ? build_profile(out, 1536) : 0;
        if (l) { *len = l; return out; }
        free(out);
    }
    return NULL;
}

static int (*o_w1status)(int64_t, int *);
static int (*o_w1read)(int64_t, void *, uint64_t);
static int (*o_w1del)(int64_t);
static int h_w1status(int64_t id, int *code)
{
    Fake *ff = fake_find(id);
    if (ff) { if (code) *code = ff->status ? ff->status : 200; lg("  answered req=%lld status %d", (long long)id, code ? *code : 0); return 0; }
    return o_w1status(id, code);
}
static int h_w1read(int64_t id, void *d, uint64_t n)
{
    Fake *f = fake_find(id);
    if (!f) return o_w1read(id, d, n);
    size_t left = f->len - f->pos, k = n < left ? (size_t)n : left;
    if (k) memcpy(d, f->body + f->pos, k);
    f->pos += k;
    lg("  answered req=%lld read %zu bytes (%zu/%zu)", (long long)id, k, f->pos, f->len);
    return (int)k;
}
static int h_w1del(int64_t id)
{
    Fake *f = fake_find(id);
    if (f) { fake_free(f); lg("  answered req=%lld deleted", (long long)id); }
    return o_w1del(id);
}

/* ---- web api v1 + v2 ---- */
static int (*o_w1ctxA)(int, int);
static int (*o_w1req)(int, const char *, const char *, int, void *, int64_t *);
static int (*o_w1send2)(int64_t, const void *, uint64_t, void *);
static int (*o_w1send)(int64_t, const void *, uint64_t);
static int (*o_w2uctx)(int, int);
static int (*o_w2req)(int, const char *, const char *, const char *, void *, int64_t *);
static int (*o_w2send)(int64_t, const void *, uint64_t, void *);


/* which local user owns each context + each requests method/path (for forwarding writes) */
static struct { int ctx, user; } g_ctxu[96];
static void ctx_note(int ctx, int user) { if (ctx <= 0) return; int k = ctx % 96; g_ctxu[k].ctx = ctx; g_ctxu[k].user = user; }
static int ctx_linked(int ctx) { int k = (ctx > 0 ? ctx : 0) % 96; return g_ctxu[k].ctx == ctx ? is_linked(g_ctxu[k].user) : 1; }
typedef struct { int64_t id; int linked; char method[8]; char key[400]; } ReqMeta;
static ReqMeta g_reqm[64];
static void req_note(int64_t id, int linked, const char *method, const char *grp, const char *path)
{
    ReqMeta *r = &g_reqm[(uint64_t)id % 64];
    r->id = id; r->linked = linked; snprintf(r->method, sizeof r->method, "%s", method ? method : "GET");
    snprintf(r->key, sizeof r->key, "%s%s", grp ? grp : "", path ? path : "");
}
static ReqMeta *req_find(int64_t id) { ReqMeta *r = &g_reqm[(uint64_t)id % 64]; return r->id == id ? r : NULL; }
static int forward_write(ReqMeta *r, const void *d, uint64_t n, Fake **out);   /* in the portal code */
/* reads that depend on the query (exact list/order) - always live from psnr, not the 60s file */
static int is_live_key(const char *k) { return k && (!strncmp(k, "userProfile/v1/users/profiles2?", 31) || !strncmp(k, "sessionManager/", 15)); }   /* party stuff always live */
static int is_live_gp(const char *g, const char *p) { char k[64]; snprintf(k, sizeof k, "%s%s", g ? g : "", p ? p : ""); return is_live_key(k); }
/* CreateContext by online id - old friends lib uses it, real one refuses our name so per user context */
static int (*o_w1ctx)(int, NpOnlineId *);
static int h_w1ctx(int lib, NpOnlineId *oid)
{
    int rc = o_w1ctx(lib, oid);
    int ours = oid && !strncmp(oid->data, g_name, 16);
    if (rc > 0) ctx_note(rc, ours ? g_linkedUser : -2);
    if (rc < 0 && g_fake && ours && g_linkedUser != -1 && o_w1ctxA) {
        int r2 = o_w1ctxA(lib, g_linkedUser);
        ctx_note(r2, g_linkedUser);
        lg("WebApi.CreateContext lib=%d id='%.16s' real=%#x -> per-user context %#x (user %#x)", lib, oid ? oid->data : "", rc, r2, g_lastUser);
        return r2;
    }
    lg("WebApi.CreateContext lib=%d id='%.16s' -> %#x", lib, oid ? oid->data : "", rc);
    return rc;
}
static const char *M1[] = { "GET", "POST", "PUT", "DELETE", "PATCH" };

static void body(const char *tag, int64_t id, const void *d, uint64_t n)
{
    if (!d || !n) return;
    char b[401]; uint64_t k = n < 400 ? n : 400;
    for (uint64_t i = 0; i < k; i++) { char c = ((const char *)d)[i]; b[i] = (c >= 32 && c < 127) ? c : '.'; }
    b[k] = 0;
    lg("  %s req=%lld body(%llu)=%s", tag, (long long)id, (unsigned long long)n, b);
}
static int h_w1ctxA(int lib, int user) { int rc = o_w1ctxA(lib, user); ctx_note(rc, user); lg("WebApi.CreateContextA lib=%d user=%#x -> %#x", lib, user, rc); return rc; }
static int h_w1req(int ctx, const char *grp, const char *path, int m, void *p, int64_t *id)
{
    int rc = o_w1req(ctx, grp, path, m, p, id);
    lg("WebApi.CreateRequest ctx=%d %s %s%s -> rc=%#x req=%lld", ctx, (m >= 0 && m < 5) ? M1[m] : "?", grp ? grp : "", path ? path : "", rc, id ? (long long)*id : -1LL);
    if (rc == 0 && id) {
        int lk = ctx_linked(ctx);
        req_note(*id, lk, (m >= 0 && m < 5) ? M1[m] : "GET", grp, path);
        size_t l = 0; char *a = (lk && m == 0 && !is_live_gp(grp, path)) ? answer_for(grp, path, &l) : NULL;
        Fake *f = a ? fake_new(*id) : NULL;
        if (f) { f->body = a; f->len = l; f->status = 200; lg("  -> will answer req=%lld ourselves (%zu bytes)", (long long)*id, l); }
        else free(a);
    }
    return rc;
}
typedef struct { int32_t httpStatus; void *errorObject; uint64_t errorObjectSize; uint64_t responseDataSize; } RespInfo;
static int h_w1send2(int64_t id, const void *d, uint64_t n, void *o)
{
    Fake *f = fake_find(id);
    if (!f) { ReqMeta *r = req_find(id); if (r && r->linked && (strcmp(r->method, "GET") || is_live_key(r->key))) forward_write(r, d, n, &f); }
    if (f) { RespInfo *ri = (RespInfo *)o; if (ri) { ri->httpStatus = f->status ? f->status : 200; ri->responseDataSize = f->len; } lg("WebApi.SendRequest2 req=%lld -> answered (%d, %zu bytes)", (long long)id, f->status, f->len); return 0; }
    body("send2", id, d, n); (void)o_w1send2; lg("WebApi.SendRequest2 req=%lld -> not answered, blocked (no Sony contact)", (long long)id); return (int)0x80550006;
}
static int h_w1send(int64_t id, const void *d, uint64_t n)
{
    Fake *f = fake_find(id);
    if (!f) { ReqMeta *r = req_find(id); if (r && r->linked && (strcmp(r->method, "GET") || is_live_key(r->key))) forward_write(r, d, n, &f); }
    if (f) { lg("WebApi.SendRequest req=%lld -> answered (%d, %zu bytes)", (long long)id, f->status, f->len); return 0; }
    body("send", id, d, n); (void)o_w1send; lg("WebApi.SendRequest req=%lld -> not answered, blocked (no Sony contact)", (long long)id); return (int)0x80550006;
}
/* v2 fake sessions - sonys lib refuses a user that never had psn (0x80559b0c) so the linked user
 * gets our own context id. requests on it never touch sonys lib, psnr answers them */
#define FAKE_CTX_BASE 0x7EE00000
#define FAKE_REQ_BASE 0x7EE0000000000000LL
static atomic_int g_fctx, g_freq;
static int is_fake_ctx(int c) { return c >= FAKE_CTX_BASE && c < FAKE_CTX_BASE + 0x100000; }
static int is_fake_req(int64_t id) { return id >= FAKE_REQ_BASE && id < FAKE_REQ_BASE + 0x100000000LL; }
static int h_w2uctx(int lib, int user)
{
    int rc = o_w2uctx(lib, user);
    if (rc < 0 && g_fake && is_linked(user)) { int f = FAKE_CTX_BASE + atomic_fetch_add(&g_fctx, 1) + 1; lg("WebApi2.CreateUserContext lib=%d user=%#x real_rc=%#x -> our session %#x", lib, user, rc, f); rc = f; }
    else lg("WebApi2.CreateUserContext lib=%d user=%#x -> %#x", lib, user, rc);
    ctx_note(rc, user); return rc;
}
static int (*o_w2delctx)(int);
static int h_w2delctx(int c) { if (is_fake_ctx(c)) return 0; return o_w2delctx(c); }
/* ---- push events on our fake contexts (member joined, invites etc) ----
 * sonys push funcs reject our fake contexts (0x80553404) and on 9.00 the party layer wont make a party
 * without them (retries ~10x a sec). for ours just say ok and save every callback so we can
 * fire events through them later */
typedef struct { int used, id, kind; int ctx; int filter; void *cb; void *arg; char pctx[40]; } PushReg;
static PushReg g_pushStore[64], *g_push = g_pushStore; static atomic_int g_pushSeq;
/* shared between copies (hot reload), first copy's table found through a per process file */
static void push_table_init(void)
{
    static int done; if (done) return; done = 1;
    char path[128]; unsigned pid = (unsigned)orbis_syscall(20); uint64_t key = proc_key();
    snprintf(path, sizeof path, UD "/GoldHEN/psnr/pushreg_%s_%u.txt", REG_KIND, pid);
    int fd = sceKernelOpen(path, 0, 0);
    if (fd >= 0) {
        char b[80] = {0}; sceKernelRead(fd, b, sizeof b - 1); sceKernelClose(fd);
        unsigned long long k = 0, a = 0;
        if (sscanf(b, "%llx %llx", &k, &a) == 2 && k == key && key && a) { g_push = (PushReg *)(uintptr_t)a; return; }
    }
    fd = sceKernelOpen(path, 0x601, 0666);
    if (fd >= 0) { char b[80]; int l = snprintf(b, sizeof b, "%llx %llx\n", (unsigned long long)key, (unsigned long long)(uintptr_t)g_pushStore); sceKernelWrite(fd, b, (size_t)l); sceKernelClose(fd); }
}
static int push_add(int kind, int ctx, int filter, void *cb, void *arg, const char *pctx)
{
    push_table_init();
    int id = 0x7e0000 + atomic_fetch_add(&g_pushSeq, 1) + 1;
    for (int i = 0; i < 64; i++) if (!g_push[i].used) {
        g_push[i] = (PushReg){ 1, id, kind, ctx, filter, cb, arg, "" };
        if (pctx) snprintf(g_push[i].pctx, sizeof g_push[i].pctx, "%.36s", pctx);
        break;
    }
    return id;
}
static int (*o_p2ctx)(int);
static int h_p2ctx(int user) { int rc = o_p2ctx(user); lg("PUSH2 CreateUserContext user=%#x rc=%#x", user, rc); if (rc < 0 && g_fake && is_linked(user)) return 0; return rc; }
static int (*o_p2del)(int);
static int h_p2del(int user) { int rc = o_p2del(user); if (rc < 0 && g_fake && is_linked(user)) return 0; return rc; }
static int (*o_p2wait)(void *);
static atomic_int c_p2wait;
static int h_p2wait(void *a) { int rc = o_p2wait(a); if (atomic_fetch_add(&c_p2wait, 1) < 5) lg("PUSH2 WaitCallback -> %#x", rc); return rc; }
static int (*o_p2init)(void *);
static int h_p2init(void *a) { int rc = o_p2init(a); lg("PUSH2 Init -> %#x", rc); return rc; }
static int (*o_pregcb)(int, int, void *, void *);
static int h_pregcb(int ctx, int filter, void *cb, void *arg)
{
    if (!is_fake_ctx(ctx)) { int rid = o_pregcb(ctx, filter, cb, arg); if (rid >= 0) { int our = push_add(1, ctx, filter, cb, arg, NULL); for (int q = 0; q < 64; q++) if (g_push[q].used && g_push[q].id == our) g_push[q].id = rid; lg("PUSH RegisterCallback ctx=%#x filter=%d cb=%p -> %#x (real, recorded)", ctx, filter, cb, rid); } return rid; }
    int id = push_add(1, ctx, filter, cb, arg, NULL);
    lg("PUSH RegisterCallback ctx=%#x filter=%d cb=%p -> %#x (ours)", ctx, filter, cb, id); return id;
}
static int (*o_punregcb)(int, int);
static int h_punregcb(int ctx, int id) { if (!is_fake_ctx(ctx)) return o_punregcb(ctx, id); for (int i = 0; i < 64; i++) if (g_push[i].used && g_push[i].id == id) g_push[i].used = 0; return 0; }
static int (*o_pcreatectx)(int, char *);
static int h_pcreatectx(int ctx, char *out)
{
    if (!is_fake_ctx(ctx)) return o_pcreatectx(ctx, out);
    unsigned n = (unsigned)atomic_fetch_add(&g_pushSeq, 1) + 1;
    if (out) snprintf(out, 37, "7ee0%04x-0000-4000-8000-%012x", n & 0xffff, (unsigned)ctx);
    lg("PUSH CreatePushContext ctx=%#x -> '%s' (ours)", ctx, out ? out : "");
    return 0;
}
static int (*o_pdelctx)(int, const char *);
static int h_pdelctx(int ctx, const char *p) { if (!is_fake_ctx(ctx)) return o_pdelctx(ctx, p); return 0; }
static int (*o_pstartctx)(int, void *);
static int h_pstartctx(int ctx, void *p) { if (!is_fake_ctx(ctx)) return o_pstartctx(ctx, p); lg("PUSH StartPushContextCallback ctx=%#x p=%p (ours)", ctx, p); return 0; }
/* RegisterPushContextCallback(ctx, filter, cb, arg) - from sonys wrapper (0x17ef00 on 9.00) */
static int (*o_pregpctx)(int, int, void *, void *);
static int h_pregpctx(int ctx, int filter, void *cb, void *arg)
{
    if (!is_fake_ctx(ctx)) { int rid = o_pregpctx(ctx, filter, cb, arg); if (rid >= 0) { int our = push_add(2, ctx, filter, cb, arg, NULL); for (int q = 0; q < 64; q++) if (g_push[q].used && g_push[q].id == our) g_push[q].id = rid; lg("PUSH RegisterPushContextCallback ctx=%#x filter=%d cb=%p -> %#x (real, recorded)", ctx, filter, cb, rid); } return rid; }
    int id = push_add(2, ctx, filter, cb, arg, NULL);
    lg("PUSH RegisterPushContextCallback ctx=%#x filter=%d cb=%p -> %#x (ours)", ctx, filter, cb, id); return id;
}
static int (*o_punregpctx)(int, int);
static int h_punregpctx(int ctx, int id) { if (!is_fake_ctx(ctx)) return o_punregpctx(ctx, id); for (int i = 0; i < 64; i++) if (g_push[i].used && g_push[i].id == id) g_push[i].used = 0; return 0; }
static int (*o_w2tmo)(int64_t, uint32_t);
static int h_w2tmo(int64_t id, uint32_t t) { if (is_fake_req(id)) return 0; return o_w2tmo(id, t); }   /* timeouts on fake requests - accept */
static int (*o_w2hdr)(int64_t, const char *, const char *);
static int h_w2hdr(int64_t id, const char *n, const char *v) { if (is_fake_req(id)) return 0; return o_w2hdr(id, n, v); }
static int h_w2req(int ctx, const char *grp, const char *path, const char *m, void *p, int64_t *id)
{
    int rc;
    if (is_fake_ctx(ctx)) { rc = 0; if (id) *id = FAKE_REQ_BASE + atomic_fetch_add(&g_freq, 1) + 1; }
    else rc = o_w2req(ctx, grp, path, m, p, id);
    lg("WebApi2.CreateRequest ctx=%d %s %s%s -> rc=%#x req=%lld", ctx, m ? m : "?", grp ? grp : "", path ? path : "", rc, id ? (long long)*id : -1LL);
    if (rc == 0 && id) {
        int lk = ctx_linked(ctx);
        req_note(*id, lk, m, grp, path);
        size_t l = 0; char *a = (lk && (!m || !strcmp(m, "GET")) && !is_live_gp(grp, path)) ? answer_for(grp, path, &l) : NULL;
        Fake *f = a ? fake_new(*id) : NULL;
        if (f) { f->body = a; f->len = l; f->status = 200; lg("  -> will answer v2 req=%lld ourselves (%zu bytes)", (long long)*id, l); }
        else free(a);
    }
    return rc;
}
/* Int version (9.00 session manager) - one extra arg before the id ptr, otherwise same */
static int (*o_w2ireq)(int, const char *, const char *, const char *, void *, void *, int64_t *);
static int h_w2ireq(int ctx, const char *grp, const char *path, const char *m, void *p, void *x, int64_t *id)
{
    if (!is_fake_ctx(ctx)) { int rc = o_w2ireq(ctx, grp, path, m, p, x, id); lg("WebApi2.IntCreateRequest ctx=%d %s %s%s -> rc=%#x", ctx, m ? m : "?", grp ? grp : "", path ? path : "", rc);
        if (rc == 0 && id) req_note(*id, ctx_linked(ctx), m, grp, path); return rc; }
    lg("WebApi2.IntCreateRequest (ours) ->");
    return h_w2req(ctx, grp, path, m, p, id);
}
static int h_w2send(int64_t id, const void *d, uint64_t n, void *o)
{
    body("send", id, d, n);
    Fake *f = fake_find(id);
    if (!f) { ReqMeta *r = req_find(id); if (r && r->linked && (strcmp(r->method, "GET") || is_live_key(r->key))) forward_write(r, d, n, &f); }
    if (f) { RespInfo *ri = (RespInfo *)o; if (ri) { ri->httpStatus = f->status ? f->status : 200; ri->responseDataSize = f->len; } lg("WebApi2.SendRequest req=%lld -> answered (%d, %zu bytes)", (long long)id, f->status, f->len); return 0; }
    (void)o_w2send; lg("WebApi2.SendRequest req=%lld -> not answered, blocked (no Sony contact)", (long long)id); return (int)0x80550006;
}
static int (*o_w2read)(int64_t, void *, uint64_t);
static int h_w2read(int64_t id, void *d, uint64_t n)
{
    Fake *f = fake_find(id);
    if (!f) return is_fake_req(id) ? 0 : o_w2read(id, d, n);
    size_t left = f->len - f->pos, k = n < left ? (size_t)n : left;
    if (k) memcpy(d, f->body + f->pos, k);
    f->pos += k;
    lg("  answered v2 req=%lld read %zu bytes (%zu/%zu)", (long long)id, k, f->pos, f->len);
    return (int)k;
}
static int (*o_w2del)(int64_t);
static int h_w2del(int64_t id) { Fake *f = fake_find(id); if (f) { fake_free(f); lg("  answered v2 req=%lld deleted", (long long)id); } return is_fake_req(id) ? 0 : o_w2del(id); }
static int (*o_w2abort)(int64_t);
static int h_w2abort(int64_t id) { Fake *f = fake_find(id); if (f) { lg("  answered v2 req=%lld aborted", (long long)id); return 0; } return is_fake_req(id) ? 0 : o_w2abort(id); }


/* ---- id mapper: account id <-> online id from /user/data/GoldHEN/psnids.txt ("accountId<TAB>onlineId") ---- */
#define IDS_PATH UD "/GoldHEN/psnids.txt"
/* scan "accountId<TAB>onlineId" lines, text untouched */
static int ids_scan(const char *text, uint64_t acct, const char *oid, uint64_t *acct_out, char *oid_out)
{
    for (const char *ln = text; ln && *ln; ) {
        const char *nx = strchr(ln, '\n');
        size_t ll = nx ? (size_t)(nx - ln) : strlen(ln);
        const char *tab = memchr(ln, '\t', ll);
        if (ln[0] != '#' && tab) {
            const char *name = tab + 1; size_t nl = ll - (size_t)(name - ln);
            if (nl && name[nl - 1] == '\r') nl--;
            uint64_t a = strtoull(ln, NULL, 10);
            if ((acct && a == acct) || (oid && nl && strlen(oid) == nl && !strncmp(oid, name, nl))) {
                if (acct_out) *acct_out = a;
                if (oid_out) { memset(oid_out, 0, 16); memcpy(oid_out, name, nl > 16 ? 16 : nl); }
                return 1;
            }
        }
        ln = nx ? nx + 1 : NULL;
    }
    return 0;
}
static int ids_lookup(uint64_t acct, const char *oid, uint64_t *acct_out, char *oid_out)
{
    int hit = 0;
    srv_lock();
    if (g_srvAns) { const char *ids = strstr(g_srvAns, "\n#IDS"); if (ids) hit = ids_scan(ids + 5, acct, oid, acct_out, oid_out); }
    srv_unlock();
    if (hit) return 1;
    int fd = sceKernelOpen(IDS_PATH, 0, 0);
    if (fd < 0) return 0;
    char buf[16384]; int n = 0;
    while (n < (int)sizeof buf - 1) { int r = (int)sceKernelRead(fd, buf + n, sizeof buf - 1 - (size_t)n); if (r <= 0) break; n += r; }
    sceKernelClose(fd);
    buf[n] = 0;
    return ids_scan(buf, acct, oid, acct_out, oid_out);
}
/* who the linked user is - first line after "#IDS" in the answers is always yourself
 * ("<accountId>\t<onlineId>"). from memory (home screen) or the answers file (party daemon) */
static int self_from(const char *ans, uint64_t *acct, char *oid)
{
    const char *p = ans ? strstr(ans, "\n#IDS\n") : NULL; if (!p) return 0;
    p += 6; uint64_t a = strtoull(p, NULL, 10); const char *t = strchr(p, '\t'); if (!a || !t) return 0;
    t++; int k = 0; while (k < 16 && t[k] && t[k] != '\n' && t[k] != '\r') { oid[k] = t[k]; k++; } oid[k] = 0;
    *acct = a; return k >= 3;
}
static uint64_t my_acct(void)
{
    static uint64_t cached, lastTry;
    if (cached) return cached;
    uint64_t nowT = sceKernelGetProcessTime(); if (lastTry && nowT - lastTry < 5000000ull) return FAKE_ACCOUNT; lastTry = nowT;   /* miss = retry every 5s */
    uint64_t a = 0; char oid[17] = "";
    int got = 0;
    srv_lock(); if (g_srvAns) got = self_from(g_srvAns, &a, oid); srv_unlock();
    if (!got) {
        int fd = sceKernelOpen(ANSWERS_PATH, 0, 0);
        if (fd >= 0) {
            size_t cap = 2 * 1024 * 1024, n = 0; char *b = malloc(cap + 1); int r;
            while (b && n < cap && (r = sceKernelRead(fd, b + n, cap - n)) > 0) n += (size_t)r;
            sceKernelClose(fd);
            if (b) { b[n] = 0; got = self_from(b, &a, oid); free(b); }
        }
    }
    if (!got) return FAKE_ACCOUNT;
    cached = a;
    if (strcmp(oid, g_name)) { lg("ACCOUNT name '%s' -> '%s' (from PsnR)", g_name, oid); snprintf(g_name, sizeof g_name, "%s", oid); }
    lg("ACCOUNT using PsnR account id %llu for '%s'", (unsigned long long)a, g_name);
    return cached;
}
static int is_my_acct(uint64_t a) { return a && (a == FAKE_ACCOUNT || a == my_acct()); }
static int (*o_ida2o)(int, int, const uint64_t *, NpOnlineId *, int, int, int);
static int h_ida2o(int req, int user, const uint64_t *acc, NpOnlineId *out, int n, int partial, int caller)
{
    if (!is_linked(user)) return (int)0x80550006;
    (void)o_ida2o;
    int found = 0;
    for (int i = 0; i < n; i++) {
        if (out) memset(&out[i], 0, sizeof out[i]);
        if (acc && out && ids_lookup(acc[i], NULL, NULL, out[i].data)) found++;
    }
    lg("IdMapper.AccountIdToOnlineId n=%d first=%llu -> %d mapped%s", n, acc && n ? (unsigned long long)acc[0] : 0ULL, found, found == n ? "" : " (rest unknown, no Sony contact)");
    return (found == n || (partial && found)) ? 0 : (int)0x80550006;
}
static int (*o_ido2a)(int, int, const NpOnlineId *, uint64_t *, int, int, int);
static int h_ido2a(int req, int user, const NpOnlineId *in, uint64_t *out, int n, int partial, int caller)
{
    if (!is_linked(user)) return (int)0x80550006;
    (void)o_ido2a;
    int found = 0;
    for (int i = 0; i < n; i++) {
        char nm[17] = { 0 }; if (in) memcpy(nm, in[i].data, 16);
        if (out) out[i] = 0;
        if (out && ids_lookup(0, nm, &out[i], NULL)) found++;
    }
    lg("IdMapper.OnlineIdToAccountId n=%d first=%.16s -> %d mapped", n, in && n ? in[0].data : "", found);
    return (found == n || (partial && found)) ? 0 : (int)0x80550006;
}
static int (*o_ida2n)(int, int, const uint64_t *, NpId *, int, int, int);
static int h_ida2n(int req, int user, const uint64_t *acc, NpId *out, int n, int partial, int caller)
{
    if (!is_linked(user)) return (int)0x80550006;
    (void)o_ida2n;
    int found = 0;
    for (int i = 0; i < n; i++) {
        if (out) memset(&out[i], 0, sizeof out[i]);
        if (acc && out && ids_lookup(acc[i], NULL, NULL, out[i].handle.data)) found++;
    }
    lg("IdMapper.AccountIdToNpId n=%d -> %d mapped", n, found);
    return (found == n || (partial && found)) ? 0 : (int)0x80550006;
}

/* ---- portal thread: pulls this consoles answers + ids ---- */
extern int sceSysmoduleLoadModule(uint16_t id);
extern int sceNetInit(void);
extern int sceNetPoolCreate(const char *, int, int);
extern int sceSslInit(size_t);
extern int sceHttpInit(int, int, size_t);
extern int sceHttpCreateTemplate(int, const char *, int, int);
extern int sceHttpCreateConnectionWithURL(int, const char *, int);
extern int sceHttpCreateRequestWithURL(int, int, const char *, uint64_t);
extern int sceHttpAddRequestHeader(int, const char *, const char *, uint32_t);
extern int sceHttpSendRequest(int, const void *, size_t);
extern int sceHttpGetStatusCode(int, int *);
extern int sceHttpReadData(int, void *, size_t);
extern int sceHttpDeleteRequest(int);
extern int sceHttpDeleteConnection(int);
extern int sceHttpDeleteTemplate(int);
extern int sceHttpsDisableOption(int, uint32_t);
#define PORTAL_URL "https://example.com/api/answers"
static char g_key[160];   /* g_psnToken (above) = users token from the "#TOKEN" line */
static int read_key(void)
{
    char buf[4096]; int n = 0;
    int fd = sceKernelOpen(UD "/psnr/config.ini", 0, 0);
    if (fd < 0) return 0;
    while (n < (int)sizeof buf - 1) { int r = (int)sceKernelRead(fd, buf + n, sizeof buf - 1 - (size_t)n); if (r <= 0) break; n += r; }
    sceKernelClose(fd); buf[n] = 0;
    const char *p = strstr(buf, "apiKey"); if (!p) return 0;
    p = strchr(p, '='); if (!p) return 0;
    p++; while (*p == ' ' || *p == '\t') p++;
    int i = 0;
    while (*p && *p != '\r' && *p != '\n' && i < (int)sizeof g_key - 1) g_key[i++] = *p++;
    while (i > 0 && (g_key[i - 1] == ' ' || g_key[i - 1] == '\t')) i--;
    g_key[i] = 0;
    return i > 0;
}
static int g_httpCtx = -1;
static int fetch_answers(char **out, int *status)
{
    *out = NULL; *status = -1;
    if (g_httpCtx < 0) {
        sceSysmoduleLoadModule(0x0009); sceSysmoduleLoadModule(0x000A); sceSysmoduleLoadModule(0x0008);
        sceNetInit();
        int net = sceNetPoolCreate("psnrpsn", 16 * 1024, 0);
        int ssl = net >= 0 ? sceSslInit(256 * 1024) : -1;
        g_httpCtx = ssl >= 0 ? sceHttpInit(net, ssl, 256 * 1024) : -1;
        if (g_httpCtx < 0) { lg("PORTAL http init failed net=%#x ssl=%#x http=%#x", net, ssl, g_httpCtx); return 0; }
    }
    int tmpl = sceHttpCreateTemplate(g_httpCtx, "PsnR-PSN/1.0", 2, 1);
    if (tmpl < 0) return 0;
#ifdef DAEMON_MODE
    sceHttpsDisableOption(tmpl, 0x01);   /* DEV ONLY - party daemon ssl has no root CAs (0x8095f00c). TODO: pin server cert for release */
#endif
    int conn = sceHttpCreateConnectionWithURL(tmpl, PORTAL_URL, 1);
    int got = 0;
    if (conn >= 0) {
        int req = sceHttpCreateRequestWithURL(conn, 0 /* GET */, PORTAL_URL, 0);
        if (req >= 0) {
            sceHttpAddRequestHeader(req, "x-api-key", g_key, 1);
            int sr = sceHttpSendRequest(req, NULL, 0);
            if (sr < 0) { static int once; if (once++ < 3) lg("PORTAL send failed rc=%#x (tmpl=%#x conn=%#x req=%#x)", sr, tmpl, conn, req); }
            if (sr >= 0 && sceHttpGetStatusCode(req, status) >= 0 && *status == 200) {
                const size_t cap = 1024 * 1024;
                char *b = malloc(cap + 1);
                size_t n = 0; int r;
                while (b && n < cap && (r = sceHttpReadData(req, b + n, cap - n)) > 0) n += (size_t)r;
                if (b) { b[n] = 0; *out = b; got = (int)n; }
            }
            sceHttpDeleteRequest(req);
        }
        sceHttpDeleteConnection(conn);
    }
    sceHttpDeleteTemplate(tmpl);
    return got;
}
static void *portal_main(void *arg)
{
    (void)arg;
    sceKernelUsleep(3 * 1000 * 1000);
    if (!read_key()) { lg("PORTAL no PsnR key in config.ini - using local answer files only"); return NULL; }
    size_t lastLen = (size_t)-1; int lastStatus = 0;
    for (;;) {
        if (retired()) { lg("%s: newer copy loaded - this one stops", "portal_main"); return NULL; }
        char *body = NULL; int st = -1;
        int n = fetch_answers(&body, &st);
        if (n > 0 && body && body[0] == '#') {
            if (!strncmp(body, "#TOKEN\t", 7)) {
                const char *t = body + 7; size_t tl = strcspn(t, "\r\n");
                if (tl && tl < sizeof g_psnToken) { srv_lock(); memcpy(g_psnToken, t, tl); g_psnToken[tl] = 0; srv_unlock(); }
            }
            srv_lock(); char *old = g_srvAns; g_srvAns = body; srv_unlock();
            free(old);
            if ((size_t)n != lastLen) {
                lg("PORTAL answers updated: %d bytes", n);
                (void)my_acct();   /* sets account id + name for the linked user */
#if !defined(DAEMON_MODE) && !defined(MONO_MODE) && !defined(CORE_MODE) && !defined(TRACE_MODE)
                int af = sceKernelOpen(ANSWERS_PATH ".tmp", 0x601, 0600);   /* party daemon reads this (it cant fetch) */
                if (af >= 0) { srv_lock(); sceKernelWrite(af, g_srvAns, (size_t)n); srv_unlock(); sceKernelClose(af); orbis_syscall(128, ANSWERS_PATH ".tmp", ANSWERS_PATH); }
#endif
            }
            lastLen = (size_t)n; lastStatus = 200;
            sceKernelUsleep(60 * 1000 * 1000);
        } else {
            free(body);
            if (st != lastStatus) lg("PORTAL fetch failed (status %d) - keeping previous answers / local files", st);
            lastStatus = st;
            sceKernelUsleep((st == 403 || st == 404 ? 300 : 30) * 1000 * 1000);
        }
    }
    return NULL;
}

/* forward the linked users writes (PUT/POST/DELETE) to psnr: POST /api/forward with
 * x-np-method / x-np-path + sonys body. reply "status\nbody" is what sonys app gets back */
#define FORWARD_URL "https://example.com/api/forward"
#ifdef DAEMON_MODE
static int (*sceNpManagerIntGetAccountId_p)(int, uint64_t *);
#endif
#ifdef DAEMON_MODE
/* party daemon cant do https (0x8095f00c) so pass it to the home screen through files
 *   /data/GoldHEN/psnr/fwd/req_<n>.txt = "METHOD\nPATH\n" + body  ->  res_<n>.txt = "status\nbody" */
static atomic_int g_fwdSeq;
static int forward_write(ReqMeta *r, const void *d, uint64_t n, Fake **out)
{
    *out = NULL;
    sceKernelMkdir("/data/GoldHEN/psnr", 0777); sceKernelMkdir("/data/GoldHEN/psnr/fwd", 0777);
    int id = atomic_fetch_add(&g_fwdSeq, 1) + 1;
    unsigned pid = (unsigned)orbis_syscall(20);
    char rq[128], rs[128], tmp[140];
    snprintf(rq, sizeof rq, "/data/GoldHEN/psnr/fwd/req_%u_%d.txt", pid, id);
    snprintf(rs, sizeof rs, "/data/GoldHEN/psnr/fwd/res_%u_%d.txt", pid, id);
    snprintf(tmp, sizeof tmp, "%s.tmp", rq);
    int fd = sceKernelOpen(tmp, 0x601, 0666);
    if (fd < 0) { lg("FORWARD %s %s -> bridge file failed", r->method, r->key); return 0; }
    uint64_t me = 0; int lu = g_linkedUser;
    if (sceNpManagerIntGetAccountId_p && lu != -1) sceNpManagerIntGetAccountId_p(lu, &me);   /* the id this console has for us */
    char h[520]; int hl = snprintf(h, sizeof h, "%s\n%s\nACCT=%llu\n", r->method, r->key, (unsigned long long)me);
    sceKernelWrite(fd, h, (size_t)hl); if (d && n) sceKernelWrite(fd, d, (size_t)n); sceKernelClose(fd);
    orbis_syscall(128, tmp, rq);   /* rename = done */
    for (int i = 0; i < 100; i++) {   /* 10s */
        sceKernelUsleep(100 * 1000);
        int rf = sceKernelOpen(rs, 0, 0);
        if (rf < 0) continue;
        size_t cap = 256 * 1024, got = 0; char *b = malloc(cap + 1); int k;
        while (b && got < cap && (k = sceKernelRead(rf, b + got, cap - got)) > 0) got += (size_t)k;
        sceKernelClose(rf); sceKernelUnlink(rs);
        if (!b) return 0;
        b[got] = 0;
        int status = atoi(b); char *nl = strchr(b, '\n'); const char *payload = nl ? nl + 1 : ""; size_t pl = strlen(payload);
        Fake *f = fake_new(r->id); if (!f) { free(b); return 0; }
        f->body = malloc(pl + 1); if (f->body) memcpy(f->body, payload, pl + 1);
        f->len = f->body ? pl : 0; f->status = status > 0 ? status : 200; free(b);
        lg("FORWARD %s %s -> via bridge %d (%zu bytes)", r->method, r->key, f->status, f->len);
        *out = f; return 1;
    }
    sceKernelUnlink(rq);
    lg("FORWARD %s %s -> bridge timeout", r->method, r->key);
    return 0;
}
#else
/* one POST /api/forward, reply "status\nbody" in *body (malloc'd). acct/duid optional (relay passes them) */
static int psnr_post(const char *method, const char *path, const char *acct, const char *duid, const void *d, uint64_t n, char **pbody, size_t *pgot, int *pst)
{
    *pbody = NULL; *pgot = 0; *pst = -1;
    if (!g_key[0] && !read_key()) return 0;
    int st = -1; char *body = NULL; size_t got = 0;
    if (g_httpCtx < 0) { char *tmp = NULL; int s2; fetch_answers(&tmp, &s2); free(tmp); }   /* http init */
    if (g_httpCtx >= 0) {
        int tmpl = sceHttpCreateTemplate(g_httpCtx, "PsnR-PSN/1.0", 2, 1);
        int conn = tmpl >= 0 ? sceHttpCreateConnectionWithURL(tmpl, FORWARD_URL, 1) : -1;
        int req = conn >= 0 ? sceHttpCreateRequestWithURL(conn, 1 /* POST */, FORWARD_URL, n) : -1;
        if (req >= 0) {
            sceHttpAddRequestHeader(req, "x-api-key", g_key, 1);
            sceHttpAddRequestHeader(req, "x-np-method", method, 1);
            sceHttpAddRequestHeader(req, "x-np-path", path, 1);
            if (acct && *acct) sceHttpAddRequestHeader(req, "x-np-acct", acct, 1);
            if (duid && *duid) sceHttpAddRequestHeader(req, "x-np-duid", duid, 1);
            sceHttpAddRequestHeader(req, "Content-Type", "application/octet-stream", 1);
            if (sceHttpSendRequest(req, d, (size_t)n) >= 0 && sceHttpGetStatusCode(req, &st) >= 0 && st == 200) {
                const size_t cap = 256 * 1024;
                body = malloc(cap + 1); int rr;
                while (body && got < cap && (rr = sceHttpReadData(req, body + got, cap - got)) > 0) got += (size_t)rr;
                if (body) body[got] = 0;
            }
            sceHttpDeleteRequest(req);
        }
        if (conn >= 0) sceHttpDeleteConnection(conn);
        if (tmpl >= 0) sceHttpDeleteTemplate(tmpl);
    }
    *pbody = body; *pgot = got; *pst = st;
    return body && got;
}
static int forward_write(ReqMeta *r, const void *d, uint64_t n, Fake **out)
{
    *out = NULL;
    if (!g_key[0] && !read_key()) { lg("FORWARD %s %s -> no PsnR key", r->method, r->key); return 0; }
    int st = -1; char *body = NULL; size_t got = 0;
    psnr_post(r->method, r->key, NULL, NULL, d, n, &body, &got, &st);
    if (!body || !got) { free(body); lg("FORWARD %s %s -> PsnR unreachable (portal status %d)", r->method, r->key, st); return 0; }
    int status = atoi(body);
    char *nl = strchr(body, '\n');
    const char *payload = nl ? nl + 1 : "";
    size_t pl = strlen(payload);
    Fake *f = fake_new(r->id);
    if (!f) { free(body); return 0; }
    f->body = malloc(pl + 1); if (f->body) memcpy(f->body, payload, pl + 1);
    f->len = f->body ? pl : 0; f->status = status > 0 ? status : 200;
    free(body);
    lg("FORWARD %s %s -> PsnR %d (%zu bytes)", r->method, r->key, f->status, f->len);
    *out = f;
    return 1;
}
#endif
#ifndef DAEMON_MODE
/* ---- party relay on the console (no pc bridge) ----
 * daemon cant do https so it drops requests in /data/GoldHEN/psnr/fwd/req_<pid>_<n>.txt
 * ("METHOD\nPATH\nACCT=<id>\n" + body). home screen sends each to psnr and writes
 * res_<pid>_<n>.txt = "status\nbody". also keeps the daemons answers file updated (portal_main) */
#define FWD_DIR UD "/GoldHEN/psnr/fwd"
static void relay_duid(char *out)
{
    out[0] = 0;
    int fd = sceKernelOpen(UD "/GoldHEN/psnr/duid.txt", 0, 0);   /* daemon writes this from its localDuid */
    if (fd >= 0) { int k = sceKernelRead(fd, out, 32); sceKernelClose(fd); out[k == 32 ? 32 : 0] = 0; }
}
static void relay_one(const char *name)
{
    char rq[160], rs[160], tmp[170];
    snprintf(rq, sizeof rq, FWD_DIR "/%s", name);
    snprintf(rs, sizeof rs, FWD_DIR "/res_%s", name + 4);
    snprintf(tmp, sizeof tmp, "%s.tmp", rs);
    int fd = sceKernelOpen(rq, 0, 0); if (fd < 0) return;
    const size_t cap = 256 * 1024; char *b = malloc(cap + 1); size_t got = 0; int k;
    while (b && got < cap && (k = sceKernelRead(fd, b + got, cap - got)) > 0) got += (size_t)k;
    sceKernelClose(fd); sceKernelUnlink(rq);
    if (!b) return;
    b[got] = 0;
    char *method = b, *nl1 = strchr(b, '\n'); if (!nl1) { free(b); return; } *nl1 = 0;
    char *path = nl1 + 1, *nl2 = strchr(path, '\n'); if (!nl2) { free(b); return; } *nl2 = 0;
    char *rest = nl2 + 1, acct[32] = "";
    if (!strncmp(rest, "ACCT=", 5)) { char *e = strchr(rest, '\n'); if (e) { size_t l = (size_t)(e - rest - 5); if (l < sizeof acct) { memcpy(acct, rest + 5, l); acct[l] = 0; } rest = e + 1; } }
    if (!strcmp(acct, "0")) acct[0] = 0;
    char duid[33]; relay_duid(duid);
    char *body = NULL; size_t bl = 0; int st = -1;
    psnr_post(method, path, acct, duid, rest, (uint64_t)(got - (size_t)(rest - b)), &body, &bl, &st);
    int wf = sceKernelOpen(tmp, 0x601, 0666);
    if (wf >= 0) {
        if (body && bl) sceKernelWrite(wf, body, bl); else sceKernelWrite(wf, "503\n{\"error\":{\"code\":2105347,\"message\":\"Service unavailable\"}}", 56);
        sceKernelClose(wf); orbis_syscall(128, tmp, rs);   /* rename = done */
    }
    lg("RELAY %s %.90s -> %d (%zu bytes)", method, path, body && bl ? atoi(body) : 503, bl);
    free(body); free(b);
}
static void *relay_main(void *arg)
{
    (void)arg;
    sceKernelMkdir(UD "/GoldHEN/psnr", 0777); sceKernelMkdir(FWD_DIR, 0777);
    lg("RELAY party relay up (%s)", FWD_DIR);
    for (;;) {
        if (retired()) { lg("%s: newer copy loaded - this one stops", "relay_main"); return NULL; }
        static uint64_t lastWork; uint64_t now = sceKernelGetProcessTime();
        sceKernelUsleep(now - lastWork < 15 * 1000000ull ? 150 * 1000 : 1000 * 1000);   /* only fast while a party is busy */
        int fd = sceKernelOpen(FWD_DIR, 0x20000 /* O_DIRECTORY */, 0);
        if (fd < 0) continue;
        char buf[4096]; int n; char names[16][96]; int cnt = 0;
        while ((n = sceKernelGetdents(fd, buf, sizeof buf)) > 0 && cnt < 16) {
            for (int off = 0; off + 8 <= n && cnt < 16;) {
                uint16_t reclen; memcpy(&reclen, buf + off + 4, 2);
                unsigned namelen = (unsigned char)buf[off + 7];
                if (reclen < 9 || off + reclen > n || namelen + 8u >= reclen) break;
                const char *nm = buf + off + 8;
                if (namelen > 8 && namelen < 95 && !memcmp(nm, "req_", 4) && !memcmp(nm + namelen - 4, ".txt", 4)) { memcpy(names[cnt], nm, namelen); names[cnt][namelen] = 0; cnt++; }
                off += reclen;
            }
        }
        sceKernelClose(fd);
        for (int i = 0; i < cnt; i++) relay_one(names[i]);
        if (cnt) lastWork = sceKernelGetProcessTime();
        {   /* push - grab this users events (joined/left, invites) every ~2s and pass them to the daemon */
            static uint64_t lastPoll; static unsigned evn; uint64_t t = sceKernelGetProcessTime();
            if (t - lastPoll > 2000000ull) {
                lastPoll = t;
                char *body = NULL; size_t bl = 0; int st = -1;
                if (psnr_post("POST", "psnr/pushPoll", NULL, NULL, "{}", 2, &body, &bl, &st) && body) {
                    char *nl = strchr(body, '\n'); char *ev = nl ? nl + 1 : NULL;   /* "200\n" then one event per line */
                    sceKernelMkdir(UD "/GoldHEN/psnr/push", 0777);
                    while (ev && *ev) {
                        char *end = strchr(ev, '\n'); size_t L = end ? (size_t)(end - ev) : strlen(ev);
                        if (L > 10) {
                            char pth[160], tmp[170]; snprintf(pth, sizeof pth, UD "/GoldHEN/psnr/push/evt_%u.txt", ++evn); snprintf(tmp, sizeof tmp, "%s.tmp", pth);
                            int fd = sceKernelOpen(tmp, 0x601, 0666);
                            if (fd >= 0) { sceKernelWrite(fd, ev, L); sceKernelClose(fd); orbis_syscall(128, tmp, pth); }
                            lg("PUSH event in: %.120s", ev);
                        }
                        ev = end ? end + 1 : NULL;
                    }
                }
                free(body);
            }
        }
    }
    return NULL;
}
#endif
static void *sym(int h, const char *name);
static int lib(const char *n);
#ifdef DAEMON_MODE
/* DEV - why https fails in the party daemon (0x8095f00c) */
static void https_try(const char *tag, const char *url, uint32_t off)
{
    if (g_httpCtx < 0) { char *t = NULL; int s2; fetch_answers(&t, &s2); free(t); }
    int tmpl = sceHttpCreateTemplate(g_httpCtx, "PsnR-PSN/1.0", 2, 1);
    if (off && tmpl >= 0) sceHttpsDisableOption(tmpl, off);
    int conn = tmpl >= 0 ? sceHttpCreateConnectionWithURL(tmpl, url, 1) : -1;
    int req = conn >= 0 ? sceHttpCreateRequestWithURL(conn, 0, url, 0) : -1;
    int sr = req >= 0 ? sceHttpSendRequest(req, NULL, 0) : -1, st = -1;
    if (sr >= 0) sceHttpGetStatusCode(req, &st);
    lg("HTTPSDIAG %s off=%#x tmpl=%#x conn=%#x req=%#x send=%#x status=%d", tag, off, tmpl, conn, req, sr, st);
    if (req >= 0) sceHttpDeleteRequest(req);
    if (conn >= 0) sceHttpDeleteConnection(conn);
    if (tmpl >= 0) sceHttpDeleteTemplate(tmpl);
}
__attribute__((unused)) static void *https_diag(void *a)
{
    (void)a; sceKernelUsleep(2 * 1000 * 1000);
    { extern int sceNetResolverCreate(const char *, int, int); extern int sceNetResolverStartNtoa(int, const char *, void *, int, int, int); extern int sceNetResolverDestroy(int);
      int pool = sceNetPoolCreate("psnrdns", 32 * 1024, 0); unsigned char a[4] = {0}; int r = -1;
      int rid = pool >= 0 ? sceNetResolverCreate("psnrdiag", pool, 0) : -1;
      if (rid >= 0) { r = sceNetResolverStartNtoa(rid, "example.com", a, 5 * 1000 * 1000, 2, 0); sceNetResolverDestroy(rid); }
      lg("HTTPSDIAG resolver pool=%#x rid=%#x rc=%#x -> %u.%u.%u.%u", pool, rid, r, a[0], a[1], a[2], a[3]); }
    { int h = lib("libSceNetCtl.sprx"); int (*ctlinit)(void) = (int (*)(void))sym(h, "sceNetCtlInit");
      int (*ctlstate)(int *) = (int (*)(int *))sym(h, "sceNetCtlGetState"); int st = -1, rc2 = -1;
      int rc = ctlinit ? ctlinit() : -1; if (ctlstate) rc2 = ctlstate(&st);
      lg("HTTPSDIAG netctl init=%#x getstate=%#x state=%d", rc, rc2, st); }
    {   /* sonys party code uses libSceHttp2 - does https work through that */
        int h2 = lib("libSceHttp2.sprx");
        int (*i2)(int, int, size_t, int) = (int (*)(int, int, size_t, int))sym(h2, "sceHttp2Init");
        int (*t2)(int, const char *, int, int) = (int (*)(int, const char *, int, int))sym(h2, "sceHttp2CreateTemplate");
        int (*r2)(int, const char *, const char *, uint64_t) = (int (*)(int, const char *, const char *, uint64_t))sym(h2, "sceHttp2CreateRequestWithURL");
        int (*s2)(int, const void *, size_t) = (int (*)(int, const void *, size_t))sym(h2, "sceHttp2SendRequest");
        int (*g2)(int, int *) = (int (*)(int, int *))sym(h2, "sceHttp2GetStatusCode");
        int (*d2)(int) = (int (*)(int))sym(h2, "sceHttp2DeleteRequest");
        int hs2 = lib("libSceSsl2.sprx"); int (*si2)(size_t) = (int (*)(size_t))sym(hs2, "sceSslInit");
        int net = sceNetPoolCreate("psnrh2", 64 * 1024, 0), ssl = si2 ? si2(512 * 1024) : -1;
        int ctx = i2 ? i2(net, ssl, 512 * 1024, 8) : -1;
        lg("HTTPSDIAG h2 ssl2 lib=%#x sslInit=%p ssl=%#x ctx=%#x", hs2, (void *)si2, ssl, ctx);
        if (ctx < 0 && i2) { int ssl1 = sceSslInit(512 * 1024); ctx = i2(net, ssl1, 512 * 1024, 8); lg("HTTPSDIAG h2 retry ssl1=%#x ctx=%#x", ssl1, ctx); }
        int tm = (ctx >= 0 && t2) ? t2(ctx, "PsnR-PSN/1.0", 2, 1) : -1;
        for (int k = 0; tm < 0 && t2 && k < 64; k++) { int t = t2(k, "PsnR-PSN/1.0", 2, 1); if (t >= 0) { tm = t; ctx = k; lg("HTTPSDIAG h2 Sony's own http2 ctx = %d (tmpl %#x)", k, t); } }
        lg("HTTPSDIAG h2 lib=%#x init=%p net=%#x ssl=%#x ctx=%#x tmpl=%#x", h2, (void *)i2, net, ssl, ctx, tm);
        static const char *u[] = { "https://example.com/robots.txt", "https://www.google.com/robots.txt" };
        for (int k = 0; k < 2 && tm >= 0 && r2 && s2; k++) {
            int rq = r2(tm, "GET", u[k], 0), sr = -1, st = -1;
            if (rq >= 0) { sr = s2(rq, NULL, 0); if (sr >= 0 && g2) g2(rq, &st); if (d2) d2(rq); }
            lg("HTTPSDIAG h2 %s req=%#x send=%#x status=%d", u[k], rq, sr, st);
        }
    }
    return NULL;
}
#endif
/* ---- log every dns name + http(s) url the ui asks for ---- */
static atomic_int c_net;
static int (*o_dns)(int, const char *, void *, int, int, int);
static int (*o_hconn)(int, const char *, int);
static int (*o_hreq)(int, int, const char *, uint64_t);
static int (*o_h2req)(int, const char *, const char *, uint64_t);
static int h_dns(int rid, const char *host, void *addr, int to, int retry, int fl)
{
    int rc = o_dns(rid, host, addr, to, retry, fl);
    if (atomic_fetch_add(&c_net, 1) < 300) lg("DNS %s -> %#x", host ? host : "?", rc);
    return rc;
}
static int sony_url(const char *u)
{
    if (!u) return 0;
    const char *h = strstr(u, "://"); h = h ? h + 3 : u;
    const char *e = h; while (*e && *e != '/' && *e != ':' && *e != '?') e++;
    size_t n = (size_t)(e - h);
    #define SFX(x) (n >= sizeof(x) - 1 && !memcmp(e - (sizeof(x) - 1), x, sizeof(x) - 1))
    int r = SFX(".playstation.net") || SFX(".playstation.com") || SFX(".sonyentertainmentnetwork.com");
    #undef SFX
    return r;
}
static int h_hconn(int tmpl, const char *url, int ka)
{
    if (g_fake && sony_url(url)) { if (atomic_fetch_add(&c_net, 1) < 300) lg("HTTP connect %s -> BLOCKED (no Sony contact)", url); return (int)0x80431100; }
    int rc = o_hconn(tmpl, url, ka);
    if (atomic_fetch_add(&c_net, 1) < 300) lg("HTTP connect %s -> %#x", url ? url : "?", rc);
    return rc;
}
static int h_hreq(int conn, int m, const char *url, uint64_t cl)
{
    int rc = o_hreq(conn, m, url, cl);
    if (atomic_fetch_add(&c_net, 1) < 300) lg("HTTP request m=%d %s -> %#x", m, url ? url : "?", rc);
    return rc;
}
static int h_h2req(int tmpl, const char *m, const char *url, uint64_t cl)
{
    int rc = o_h2req(tmpl, m, url, cl);
    if (atomic_fetch_add(&c_net, 1) < 300) lg("HTTP2 request %s %s -> %#x", m ? m : "?", url ? url : "?", rc);
    return rc;
}

/* ---- setup ---- */
static void *sym(int h, const char *name) { void *f = NULL; return (h >= 0 && sceKernelDlsym(h, name, &f) == 0) ? f : NULL; }
static int lib(const char *n) { int r = 0; int h = sceKernelLoadStartModule(n, 0, NULL, 0, NULL, &r); lg("lib %s -> handle %#x", n, h); return h; }

void *hb_main(void *arg)
{
    (void)arg;
    long pid = orbis_syscall(20);
    sceKernelMkdir(UD "/GoldHEN/psnr", 0777);
    for (unsigned long long n = 1;; n++) {
        if (retired()) return NULL;
        char t[64]; int len = snprintf(t, sizeof t, "%ld %llu\n", pid, n);
        int fd = sceKernelOpen(UD "/GoldHEN/psnr/hb.txt", 0x601, 0666);
        if (fd >= 0) { sceKernelWrite(fd, t, (size_t)len); sceKernelClose(fd); }
        sceKernelUsleep(1000 * 1000);
    }
    return NULL;
}
#ifdef DAEMON_MODE
/* ---- ScePartyDaemon (NPXS21002, 13.02) - psn state comes from a STATIC "Miranda" np stack in the
 * eboot not libSceNpManager. offsets checked by bytes before hooking, other builds skipped.
 *   0x104470 sceMirandaNpGetState(user, int *state)   2 = signed in
 *   0x1042f0 sceMirandaNpGetAccountId(user, uint64_t *id)
 *   0x104330 sceMirandaNpGetOnlineId(user, SceNpOnlineId *)
 *   0x171a0  signed in lookup (tbl, user, uint64_t *out) -> "has not signed in to PSN yet" = no party
 *   0x17da0  OnUserSignedIn(daemon, user) fills the user slot + sends the event */
/* ---- auto scan - everything found from sonys own log strings, no fixed offsets ----
 * checked on 13.02 (static miranda) and 9.00 (libSceNpManager imports) */
static uint8_t *g_pbase; static size_t g_psize; static OrbisKernelModuleInfo g_pmi;
static void *g_onSignedIn;                          /* OnUserSignedIn(tbl, user) */
static uint8_t *mem_find(uint8_t *h, size_t hn, const void *n, size_t nn)
{
    if (nn > hn) return NULL;
    for (size_t i = 0; i + nn <= hn; i++) if (h[i] == *(const uint8_t *)n && !memcmp(h + i, n, nn)) return h + i;
    return NULL;
}
static uint8_t *find_cstr(const char *str)           /* start of exact c string (NUL before it) */
{
    size_t n = strlen(str); uint8_t *h = g_pbase; size_t left = g_psize;
    for (;;) {
        uint8_t *p = mem_find(h, left, str, n); if (!p) return NULL;
        if (p > g_pbase && p[-1] == 0) return p;
        left -= (size_t)(p + 1 - h); h = p + 1;
    }
}
static uint8_t *find_lea(uint8_t *target, uint8_t *from)   /* next "lea r64, [rip+X]" where X == target */
{
    uint8_t *e = g_pbase + g_psize - 7;
    for (uint8_t *p = from ? from : g_pbase; p < e; p++)
        if ((p[0] == 0x48 || p[0] == 0x4c) && p[1] == 0x8d && (p[2] & 0xc7) == 0x05) {
            int32_t d; memcpy(&d, p + 3, 4);
            if (p + 7 + d == target) return p;
        }
    return NULL;
}
static uint8_t *call_target(uint8_t *ins) { int32_t d; memcpy(&d, ins + 1, 4); return ins + 5 + d; }
static uint8_t *next_call(uint8_t *at, int lim)       /* first direct call from 'at' */
{
    for (int off = 0; off < lim;) {
        hde64s hs; unsigned il = hde64_disasm(at + off, &hs);
        if (!il || (hs.flags & F_ERROR)) return NULL;
        if (at[off] == 0xe8) return call_target(at + off);
        off += (int)il;
    }
    return NULL;
}
/* last two direct calls before 'at' */
static int calls_before(uint8_t *at, int back, uint8_t **c1, uint8_t **c2)
{
    for (int st = back; st > 0; st--) {
        uint8_t *p = at - st, *a = NULL, *b = NULL; int okp = 1;
        while (p < at) {
            hde64s hs; unsigned il = hde64_disasm(p, &hs);
            if (!il || (hs.flags & F_ERROR)) { okp = 0; break; }
            if (*p == 0xe8) { a = b; b = call_target(p); }
            p += il;
        }
        if (okp && p == at && b) { *c1 = a; *c2 = b; return 1; }
    }
    return 0;
}
static uint8_t *func_start(uint8_t *p, int lim)      /* closest "push rbp; mov rbp,rsp" above p after padding */
{
    for (uint8_t *q = p; q > p - lim && q > g_pbase; q--)
        if (((q[0] == 0x55 && q[1] == 0x48 && q[2] == 0x89 && q[3] == 0xe5) || (q[0] == 0xff && q[1] == 0x25 && !q[2] && !q[3] && !q[4] && !q[5]))   /* ff25 = older copy hooked it */
            && (q[-1] == 0x90 || q[-1] == 0xcc || q[-1] == 0xc3)) return q;
    return NULL;
}
static uint8_t *party_base(void)
{
    OrbisKernelModule mods[256]; size_t n = 0;
    if (sceKernelGetModuleList(mods, 256, &n) != 0) return NULL;
    static const char anchor[] = "SessionCache::Init() localDuid=";
    for (size_t i = 0; i < n; i++) {
        OrbisKernelModuleInfo mi; memset(&mi, 0, sizeof mi); mi.size = sizeof mi;
        if (sceKernelGetModuleInfo(mods[i], &mi) != 0 || !mi.segmentCount) continue;
        uint8_t *b = (uint8_t *)mi.segmentInfo[0].address; size_t sz = mi.segmentInfo[0].size;
        if (sz < 0x100000 || !mem_find(b, sz, anchor, sizeof anchor - 1)) continue;
        g_psize = sz; g_pmi = mi; lg("PARTY daemon image '%s' at %p size %#zx (found by its log strings)", mi.name, b, sz); return b;
    }
    return NULL;
}
static int (*o_mgst)(int, int *);
static int h_mgst(int user, int *st)
{
    int rc = o_mgst(user, st);
    if (g_fake && st && is_linked(user)) { if (*st != 2 || rc < 0) lg("PARTY Miranda GetState user=%#x real_rc=%#x real=%d -> signed in", user, rc, rc < 0 ? -1 : *st); *st = 2; return 0; }
    return rc;
}
static int (*o_mgacct)(int, uint64_t *);
static int h_mgacct(int user, uint64_t *id)
{
    int rc = o_mgacct(user, id);
    if (g_fake && id && is_linked(user) && psnr_acct()) { *id = psnr_acct(); return 0; }
    if (g_fake && id && is_linked(user) && (rc < 0 || !*id)) {
        uint64_t a = 0; int r2 = sceNpManagerIntGetAccountId_p ? sceNpManagerIntGetAccountId_p(user, &a) : -1;   /* our hooked NpManager answer */
        *id = (r2 >= 0 && a) ? a : my_acct();
        lg("PARTY Miranda GetAccountId user=%#x real_rc=%#x -> %#llx", user, rc, (unsigned long long)*id); return 0;
    }
    return rc;
}
static int (*o_mgoid)(int, NpOnlineId *);
static int h_mgoid(int user, NpOnlineId *o)
{
    int rc = o_mgoid(user, o);
    if (g_fake && o && is_linked(user)) { memset(o, 0, sizeof *o); size_t k = strlen(g_name); memcpy(o->data, g_name, k > 16 ? 16 : k); if (rc < 0) lg("PARTY Miranda GetOnlineId user=%#x real_rc=%#x -> '%s'", user, rc, g_name); return 0; }
    return rc;
}
static int (*o_mgcty)(int, char *);
static int h_mgcty(int user, char *c)
{
    int rc = o_mgcty(user, c);
    if (g_fake && c && is_linked(user) && rc < 0) { memset(c, 0, 4); c[0] = 'g'; c[1] = 'b'; lg("PARTY Miranda GetAccountCountry user=%#x real_rc=%#x -> gb", user, rc); return 0; }
    return rc;
}
/* bounded strcpy (0x173530: buf, size, src, err) - log any string too long for its buffer */
static int (*o_bcopy)(char *, uint64_t, const char *, int);
static int h_bcopy(char *dst, uint64_t n, const char *src, int err)
{
    int rc = o_bcopy(dst, n, src, err);
    if (rc != 0 && src) { char t[220]; snprintf(t, sizeof t, "%s", src); lg("PARTY string too long for %llu-byte buffer (err %#x): '%s'", (unsigned long long)n, rc, t); }
    return rc;
}
/* request string param setter (0x162320: obj, flag, const char **value), limit 0x800 */
static int (*o_sset)(void *, int, const char **);
static int h_sset(void *o, int fl, const char **pv)
{
    int rc = o_sset(o, fl, pv);
    if (rc < 0) { char t[300] = "(null)"; size_t L = 0; if (pv && *pv) { L = strlen(*pv); snprintf(t, sizeof t, "%s", *pv); } lg("PARTY request string rejected rc=%#x len=%zu: '%s'", rc, L, t); }
    return rc;
}
/* member list getter (0x19b030: list, index, out) used by the create response member match - log
 * the parsed member (out+0x40 accountId, out+0x48 platform) next to what the caller is looking for */
static int (*o_mget)(void *, int, uint8_t *);
static atomic_int c_mget;
__attribute__((noinline)) static int h_mget(void *list, int idx, uint8_t *out)
{
    uint8_t *fr = (uint8_t *)__builtin_frame_address(0);
    uint64_t ret = *(uint64_t *)(fr + 8); uint8_t *csp = fr + 16;   /* callers rsp after the call */
    int rc = o_mget(list, idx, out);
    if (atomic_fetch_add(&c_mget, 1) < 60) {
        int toff = -1;
        if (g_pbase) { uint64_t r = ret - (uint64_t)g_pbase; toff = r == 0x1aa121 ? 0x110 : r == 0x1aa461 ? 0xb0 : r == 0x1aa741 ? 0xf0 : -1; }
        uint64_t ta = toff >= 0 ? *(uint64_t *)(csp + toff) : 0; uint32_t tp = toff >= 0 ? *(uint32_t *)(csp + toff + 8) : 0;
        int cnt = list ? *(int *)((uint8_t *)list + 0x120) : -1;
        lg("PARTY member[%d/%d] rc=%#x parsed acct=%llu plat=%u | target acct=%llu plat=%u (caller +%#llx)", idx, cnt, rc,
           (unsigned long long)(rc >= 0 && out ? *(uint64_t *)(out + 0x40) : 0), rc >= 0 && out ? *(uint32_t *)(out + 0x48) : 0,
           (unsigned long long)ta, tp, (unsigned long long)(g_pbase ? ret - (uint64_t)g_pbase : ret));
    }
    return rc;
}
/* string length check (0x1623a0: flag, const char **value) -> 0x80553719 if >= 0x801 */
static int (*o_svalid)(int, const char **);
static int h_svalid(int fl, const char **pv)
{
    int rc = o_svalid(fl, pv);
    if (rc < 0) { char t[300] = "(null)"; size_t L = 0; if (pv && *pv) { L = strlen(*pv); snprintf(t, sizeof t, "%s", *pv); } lg("PARTY string validator rc=%#x len=%zu: '%s'", rc, L, t); }
    return rc;
}
/* session request builders (0x160e70 / 0x161170): obj+0xbc = session id in the path */
static int (*o_rb1)(uint8_t *, void *, void *, void *);
static int h_rb1(uint8_t *o, void *a, void *b, void *c) { char sid[140] = ""; if (o) snprintf(sid, sizeof sid, "%.128s", (const char *)(o + 0xbc)); int rc = o_rb1(o, a, b, c); lg("PARTY builder@160e70 sessionId='%s' -> %#x", sid, rc); return rc; }
static int (*o_rb2)(uint8_t *, void *, void *, void *);
static int h_rb2(uint8_t *o, void *a, void *b, void *c) { char sid[140] = ""; if (o) snprintf(sid, sizeof sid, "%.128s", (const char *)(o + 0xbc)); int rc = o_rb2(o, a, b, c); lg("PARTY builder@161170 sessionId='%s' -> %#x", sid, rc); return rc; }
static int (*o_plook)(void *, int, uint64_t *);
static int h_plook(void *tbl, int user, uint64_t *out)
{
    int rc = o_plook(tbl, user, out);
    if (rc != 0 && g_fake && is_linked(user)) {   /* party create/join check - run the daemons own sign in for this user once */
        lg("PARTY user %#x not signed in inside the daemon -> running its OnUserSignedIn", user);
        if (g_onSignedIn) ((void (*)(void *, int))g_onSignedIn)(tbl, user);
        rc = o_plook(tbl, user, out);
        lg("PARTY lookup after sign-in -> %#x", rc);
    }
    return rc;
}
/* daemons per frame user event poll (tbl, frame time). psn tells it "signed in" at boot before we
 * load, so on the first frame run its own sign in for the linked user */
static void *party_reset_main(void *a)
{
    (void)a;
    ReqMeta r; memset(&r, 0, sizeof r); r.id = -1; r.linked = 1;
    snprintf(r.method, sizeof r.method, "POST"); snprintf(r.key, sizeof r.key, "psnr/partyReset");
    Fake *f = NULL; forward_write(&r, "{}", 2, &f);
    lg("PARTY old-party reset sent -> %d", f ? f->status : -1);
    return NULL;
}
static int (*o_evloop)(void *, float);
static int g_evSigned;
static int h_evloop(void *tbl, float dt)
{
    if (!g_evSigned && g_reg && g_reg->booted) g_evSigned = 1;   /* hot reload - older copy already signed it in */
    if (!g_evSigned && g_fake && g_linkedUser != -1 && tbl) {
        if (g_reg) g_reg->booted = 1;
        g_evSigned = 1; uint64_t out = 0;
        int rc = h_plook(tbl, g_linkedUser, &out);   /* runs OnUserSignedIn if the daemon has the user signed out */
        lg("PARTY boot sign-in for user %#x -> %#x", g_linkedUser, rc);
        g_evSigned = 2;   /* fresh daemon - tell psnr to drop this user from old parties (psn does the same when a console goes away) */
    }
    if (g_evSigned == 2) {
        g_evSigned = 1;
        OrbisPthread t; scePthreadCreate(&t, NULL, party_reset_main, NULL, "psnr_partyreset");
    }
    return o_evloop(tbl, dt);
}
/* daemons own debug print (0xcc0, printf style, silent on retail) - send it all to our log */
static int (*o_dlog)(const char *, ...);
static atomic_int c_dlog;
static char g_duid[33];
static int h_dlog(const char *fmt, ...)
{
    if (fmt && atomic_fetch_add(&c_dlog, 1) < 4000) {
        char b[400]; __builtin_va_list ap; __builtin_va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); __builtin_va_end(ap);
        for (char *c = b; *c; c++) if (*c == '\n' || *c == '\r') *c = ' ';
        lg("D %s", b);
        const char *du = strstr(b, "localDuid=");   /* consoles party device id, saved for the relay */
        if (du && !g_duid[0]) { du += 10; size_t k = 0; while (k < 32 && ((du[k] >= '0' && du[k] <= '9') || (du[k] >= 'a' && du[k] <= 'f'))) k++;
            if (k == 32) { memcpy(g_duid, du, 32); g_duid[32] = 0; int fd = sceKernelOpen("/data/GoldHEN/psnr/duid.txt", 0x601, 0666); if (fd >= 0) { sceKernelWrite(fd, g_duid, 32); sceKernelClose(fd); } } }
    }
    return 0;
}
/* possible miranda wrappers taking (ptr, ptr) - log args + rc to find the one MakeRoomPartySessionMemberData uses */
static int okp(const void *p) { uintptr_t v = (uintptr_t)p; return v >= 0x100000000ull && v < 0x800000000000ull; }   /* real pointers only, not user numbers */
#define MLOGHOOK(N, OFF) static int (*o_mx##N)(void *, void *); \
static int h_mx##N(void *a, void *b) { \
    uint8_t a0[16] = {0}; if (okp(a)) memcpy(a0, a, 16); \
    int rc = o_mx##N(a, b); \
    uint8_t b0[16] = {0}; if (rc >= 0 && okp(b)) memcpy(b0, b, 16); \
    lg("PARTY mir%s rc=%#x pa=%p pb=%p a=%02x%02x%02x%02x%02x%02x%02x%02x|%02x%02x%02x%02x%02x%02x%02x%02x b=%02x%02x%02x%02x%02x%02x%02x%02x", #OFF, rc, a, b, \
       a0[0],a0[1],a0[2],a0[3],a0[4],a0[5],a0[6],a0[7],a0[8],a0[9],a0[10],a0[11],a0[12],a0[13],a0[14],a0[15], \
       b0[0],b0[1],b0[2],b0[3],b0[4],b0[5],b0[6],b0[7]); \
    return rc; }
/* 0x1043b0 = miranda GetUserIdByAccountId(uint64 accountId, int *userId). MakeRoomPartySessionMemberData asks it
 * for the member on this console, fails 0x80550006 when signed out -> map our account id back to the linked user */
static int (*o_mx2)(uint64_t, int *);
static int h_mx2(uint64_t acct, int *uid)
{
    int rc = o_mx2(acct, uid);
    if (g_fake && uid && rc < 0 && g_linkedUser != -1) {
        uint64_t mine = 0;
        if (sceNpManagerIntGetAccountId_p) sceNpManagerIntGetAccountId_p(g_linkedUser, &mine);
        if (acct == mine || is_my_acct(acct)) { *uid = g_linkedUser; lg("PARTY Miranda UserIdByAccountId %#llx real_rc=%#x -> user %#x", (unsigned long long)acct, rc, g_linkedUser); return 0; }
        lg("PARTY Miranda UserIdByAccountId %#llx rc=%#x (not ours, mine=%#llx)", (unsigned long long)acct, rc, (unsigned long long)mine);
    }
    return rc;
}
/* fws where the daemon imports these from libSceNpManager (9.00), same answers */
static int (*o_npst)(int, int *); static int h_npst(int u, int *st) { int rc = o_npst(u, st); if (g_fake && st && is_linked(u)) { if (*st != 2 || rc < 0) lg("PARTY sceNpGetState user=%#x real_rc=%#x -> signed in", u, rc); *st = 2; return 0; } return rc; }
static int (*o_npacct)(int, uint64_t *); static int h_npacct(int u, uint64_t *id) { int rc = o_npacct(u, id);
    if (g_fake && id && is_linked(u) && psnr_acct()) { *id = psnr_acct(); return 0; }
    if (g_fake && id && is_linked(u) && (rc < 0 || !*id)) { uint64_t a = 0; int r2 = sceNpManagerIntGetAccountId_p ? sceNpManagerIntGetAccountId_p(u, &a) : -1; *id = (r2 >= 0 && a) ? a : my_acct(); lg("PARTY sceNpGetAccountIdA user=%#x real_rc=%#x -> %#llx", u, rc, (unsigned long long)*id); return 0; } return rc; }
static int (*o_npoid)(int, NpOnlineId *); static int h_npoid(int u, NpOnlineId *o) { int rc = o_npoid(u, o);
    if (g_fake && o && is_linked(u)) { memset(o, 0, sizeof *o); size_t k = strlen(g_name); memcpy(o->data, g_name, k > 16 ? 16 : k); return 0; } return rc; }
static int (*o_npcty)(int, char *); static int h_npcty(int u, char *c) { int rc = o_npcty(u, c); if (g_fake && c && is_linked(u) && rc < 0) { memset(c, 0, 4); c[0] = 'g'; c[1] = 'b'; return 0; } return rc; }
static int (*o_npuid)(uint64_t, int *); static int h_npuid(uint64_t acct, int *uid) { int rc = o_npuid(acct, uid);
    if (g_fake && uid && rc < 0 && g_linkedUser != -1) { uint64_t mine = 0; if (sceNpManagerIntGetAccountId_p) sceNpManagerIntGetAccountId_p(g_linkedUser, &mine);
        if (acct == mine || is_my_acct(acct)) { *uid = g_linkedUser; lg("PARTY sceNpGetUserIdByAccountId %#llx -> user %#x", (unsigned long long)acct, g_linkedUser); return 0; } } return rc; }
/* DEV (9.00 daemon) - where does create party in group stop. entry/return logging, bytes checked */
typedef uint64_t (*fn10_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static fn10_t o_d1, o_d2, o_d3;
static uint64_t h_d1(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j)
{ lg("DIAG CreateGlPartyReq enter"); uint64_t r = o_d1(a, b, c, d, e, f, g, h, i, j); lg("DIAG CreateGlPartyReq -> %#x", (unsigned)r); return r; }
static uint64_t h_d2(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j)
{ uint64_t r = o_d2(a, b, c, d, e, f, g, h, i, j); lg("DIAG PreCheck15bc80 -> %#x", (unsigned)r); return r; }
static uint64_t h_d3(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j)
{ uint64_t r = o_d3(a, b, c, d, e, f, g, h, i, j); lg("DIAG MakeReq15c020 grp='%.40s' -> %#x", b ? (const char *)b : "", (unsigned)r); return r; }
static fn10_t o_d4, o_d5, o_d6, o_pf1, o_pf2, o_pf3;
#define DIAGHOOK(H, O, NAME) static uint64_t H(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) \
{ lg("DIAG %s enter a=%#llx b=%#llx", NAME, (unsigned long long)a, (unsigned long long)b); uint64_t r = O(a, b, c, d, e, f, g, h, i, j); lg("DIAG %s -> %#x", NAME, (unsigned)r); return r; }
DIAGHOOK(h_d4, o_d4, "PushSetup15bef0")
DIAGHOOK(h_d5, o_d5, "FilterStep15e970")
DIAGHOOK(h_d6, o_d6, "RunSync173f20")
DIAGHOOK(h_pf1, o_pf1, "sceNpWebApi2PushEventCreateFilter")
DIAGHOOK(h_pf2, o_pf2, "sceNpWebApi2PushEventCreateHandle")
DIAGHOOK(h_pf3, o_pf3, "sceNpWebApi2IntPushEventCreateCtxIndFilter")
/* DEV - which 9.00 json parsers see our party replies (first calls, raw args) */
#define CNTHOOK(H, O, NAME) static fn10_t O; static atomic_int c_##H; static uint64_t H(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) \
{ uint64_t r = O(a, b, c, d, e, f, g, h, i, j); int n = atomic_fetch_add(&c_##H, 1); \
  if (n < 12) lg("PARSE %s #%d b=%#llx c=%#llx d=%#llx -> %#x", NAME, n, (unsigned long long)b, (unsigned long long)c, (unsigned long long)d, (unsigned)r); return r; }
CNTHOOK(h_pa, o_pa, "v1Session163ab0")
CNTHOOK(h_pb, o_pb, "Member169180")
CNTHOOK(h_pc, o_pc, "GlSession17c650")
CNTHOOK(h_pd, o_pd, "GlMember17c8f0")
CNTHOOK(h_pe, o_pe, "CreateResp169e80")
CNTHOOK(h_pf, o_pf, "GlMembersKey17cbb0")
CNTHOOK(h_pg, o_pg, "Session162fb0")
/* ---- push delivery in the daemon: event files from the home screen relay -> sonys callbacks ----
 * file = "type<TAB>sessionId<TAB>json", one event each */
static void push_deliver2(const char *type, const char *sid, const char *pctx, const char *json, size_t jl);
static void *push_main(void *a)
{
    (void)a;
    sceKernelMkdir("/data/GoldHEN/psnr/push", 0777);
    for (;;) {
        sceKernelUsleep(500 * 1000);
        if (retired()) return NULL;
        int fd = sceKernelOpen("/data/GoldHEN/psnr/push", 0x20000, 0);
        if (fd < 0) continue;
        char buf[4096]; int n; char names[16][64]; int cnt = 0;
        while ((n = sceKernelGetdents(fd, buf, sizeof buf)) > 0 && cnt < 16)
            for (int off = 0; off + 8 <= n && cnt < 16;) {
                uint16_t rl; memcpy(&rl, buf + off + 4, 2); unsigned nl = (unsigned char)buf[off + 7];
                if (rl < 9 || off + rl > n || nl + 8u >= rl) break;
                const char *nm = buf + off + 8;
                if (nl > 8 && nl < 60 && !memcmp(nm, "evt_", 4) && !memcmp(nm + nl - 4, ".txt", 4)) { memcpy(names[cnt], nm, nl); names[cnt][nl] = 0; cnt++; }
                off += rl;
            }
        sceKernelClose(fd);
        for (int i = 0; i < cnt; i++) {
            char path[128]; snprintf(path, sizeof path, "/data/GoldHEN/psnr/push/%s", names[i]);
            int f = sceKernelOpen(path, 0, 0); if (f < 0) continue;
            char *b = malloc(16384); int got = b ? (int)sceKernelRead(f, b, 16383) : 0; sceKernelClose(f); sceKernelUnlink(path);
            if (!b || got <= 0) { free(b); continue; }
            b[got] = 0;
            char *t1 = strchr(b, '\t'); char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL; char *t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
            if (t1 && t2 && t3) { *t1 = 0; *t2 = 0; *t3 = 0; push_deliver2(b, t1 + 1, t2 + 1, t3 + 1, strlen(t3 + 1)); }
            free(b);
        }
    }
    return NULL;
}
/* sonys callback layouts (from the 14.02/10.xx daemon, see docs/party_push_events.md):
 *   normal:       (ctx, cbId, npServiceName, label, pTo, pToOnlineId, pFrom, pFromOnlineId, pDataType, pData, len, pExtd, nExtd, arg)
 *   push context: (ctx, cbId, pPushCtxId, type(0), svc, label, pTo, pToOnlineId, pFrom, pFromOnlineId, pDataType, pData, len, pExtd, nExtd, arg) */
/* 10.xx/14.02 - the party session client registers its push callbacks when the daemon starts, before we load,
 * so the register hooks never see them. find its listener instead:
 *   dispatcher = func with the v2 type strings (partySession:created ... ps:m:blockList:updated)
 *   vtable     = where the image data points at the dispatcher, minus 0x38
 *   listener   = heap objects whose first qword is that vtable
 * then call it the same way sonys push context callback does:
 *   vt[0x30](L); vt[0x38](L, &to, &from, pushCtxId, dataType, data, len)   (normal events: vt[0x40](L, &to, &from, dataType, data, len)) */
static uint8_t *g_plVt; static void *g_plObj[8]; static int g_plN; static atomic_int g_plScans;
static void plist_find_vt(void)
{
    uint8_t *s1 = find_cstr("psn:sessionManager:sys:v2:ps:m:blockList:updated"), *s2 = find_cstr("psn:sessionManager:sys:v2:partySession:created");
    uint8_t *disp = NULL;
    for (uint8_t *x = s1 ? find_lea(s1, NULL) : NULL; x && !disp; x = find_lea(s1, x + 1)) {
        uint8_t *f = func_start(x, 0x800);
        if (!f || !s2) continue;
        for (uint8_t *y = find_lea(s2, f); y && y < x; y = find_lea(s2, y + 1)) { disp = f; break; }
    }
    if (!disp) { lg("PUSH listener: v2 dispatcher not found (v1 firmware?)"); return; }
    for (int sgi = 1; sgi < (int)g_pmi.segmentCount && sgi < 4 && !g_plVt; sgi++) {
        uint8_t *b = (uint8_t *)g_pmi.segmentInfo[sgi].address; size_t sz = g_pmi.segmentInfo[sgi].size;
        if (!b || !(g_pmi.segmentInfo[sgi].prot & 1)) continue;
        for (size_t o = 0x38; o + 0x48 <= sz; o += 8) {
            uint8_t *vt = b + o - 0x38; uint64_t v; memcpy(&v, b + o, 8);
            if (v != (uint64_t)(uintptr_t)disp) continue;
            uint64_t n40; memcpy(&n40, vt + 0x40, 8);
            if (n40 >= (uint64_t)(uintptr_t)g_pbase && n40 < (uint64_t)(uintptr_t)(g_pbase + g_psize)) { g_plVt = vt; break; }
        }
    }
    lg("PUSH listener: dispatcher %#lx vtable %p", (long)(disp - g_pbase), (void *)g_plVt);
}
static int readable(const void *p, size_t n)
{
    OrbisKernelVirtualQueryInfo vi; memset(&vi, 0, sizeof vi);
    if (!p || ((uintptr_t)p & 7) || sceKernelVirtualQuery(p, 0, &vi, sizeof vi) != 0) return 0;
    return (uint8_t *)vi.unk01 <= (const uint8_t *)p && (const uint8_t *)p + n <= (uint8_t *)vi.unk02 && (vi.unk04 & 1);
}
/* live check - matches how sony wires it up (0x16e166 on 14.02): L[1] = owner[1], L[0x68] = owner, and owner
 * points back at L (owner+0x310 on 14.02, +0x720 on 10.xx, so search for it). freed ones fail this */
static int plist_live(void **L)
{
    if (!readable(L, 0x70)) return 0;
    void **own = (void **)L[0x68 / 8];
    if (!readable(own, 0x800) || own[1] != L[1]) return 0;
    for (int k = 2; k < 0x800 / 8; k++) if (own[k] == (void *)L) return 1;
    return 0;
}
static void plist_scan(void)
{
    if (!g_plVt || atomic_fetch_add(&g_plScans, 1) >= 6) return;    /* only a few tries, heap walk is slow */
    uint64_t want = (uint64_t)(uintptr_t)g_plVt; uint8_t *addr = NULL; int regions = 0;
    for (int guard = 0; guard < 20000 && g_plN < 8; guard++) {
        OrbisKernelVirtualQueryInfo vi; memset(&vi, 0, sizeof vi);
        if (sceKernelVirtualQuery(addr, 1, &vi, sizeof vi) != 0) break;
        uint8_t *s = (uint8_t *)vi.unk01, *e = (uint8_t *)vi.unk02;
        if (!e || e <= s) break;
        int in_img = 0;
        for (int k = 0; k < (int)g_pmi.segmentCount && k < 4; k++) { uint8_t *b = (uint8_t *)g_pmi.segmentInfo[k].address; if (s < b + g_pmi.segmentInfo[k].size && e > b) in_img = 1; }
        if ((vi.unk04 & 3) == 3 && !vi.isStack && !in_img && (size_t)(e - s) <= 512u * 1024 * 1024) {
            regions++;
            for (uint64_t *q = (uint64_t *)s; (uint8_t *)(q + 1) <= e && g_plN < 8; q++)
                if (*q == want) { g_plObj[g_plN++] = q; }
        }
        addr = e;
    }
    lg("PUSH listener: %d object(s) found in %d heap regions%s", g_plN, regions, g_plN ? "" : " (will retry on the next event)");
    for (int i = 0; i < g_plN; i++) lg("PUSH listener %d at %p", i, g_plObj[i]);
}
typedef void (*pushcb_t)(int, int, const char *, int, void *, void *, void *, void *, void *, const char *, size_t, void *, size_t, void *);
typedef void (*pctxcb_t)(int, int, const char *, int, const char *, int, void *, void *, void *, void *, void *, const char *, size_t, void *, size_t, void *);
typedef struct { uint64_t accountId; int platform; int pad; } PeerAddr;
static void push_deliver2(const char *type, const char *sid, const char *pctx, const char *json, size_t jl)
{
    push_table_init();
    PeerAddr to = { psnr_acct(), 3, 0 };                                   /* 3 = ps4 */
    NpOnlineId toOid; memset(&toOid, 0, sizeof toOid); { size_t k = strlen(g_name); memcpy(toOid.data, g_name, k > 16 ? 16 : k); }
    char dtype[72]; memset(dtype, 0, sizeof dtype); snprintf(dtype, sizeof dtype, "%s", type);
    char pc[48]; memset(pc, 0, sizeof pc); snprintf(pc, sizeof pc, "%.36s", strcmp(pctx, "-") ? pctx : "");
    int toPctx = !strncmp(type, "psn:sessionManager:sys:v2:", 26) && !strstr(type, ":noSeq:");
    int n = 0;
    if (!strncmp(type, "psn:sessionManager:sys:v2:", 26)) {   /* 10.xx/14.02 - straight to the listener */
        PeerAddr from = { 0, 0, 0 };
        if (!g_plN) plist_scan();
        for (int i = 0; i < g_plN; i++) {
            void **L = (void **)g_plObj[i];
            if (!L || *L != (void *)g_plVt || !plist_live(L)) { lg("PUSH listener %d at %p skipped (not a live listener)", i, (void *)L); continue; }
            lg("PUSH -> listener %d at %p", i, (void *)L);
            void **vt = (void **)g_plVt;
            if (toPctx) {
                if (!pc[0]) continue;
                ((void (*)(void *))vt[0x30 / 8])(L);
                ((void (*)(void *, void *, void *, const char *, const char *, const char *, size_t))vt[0x38 / 8])(L, &to, &from, pc, dtype, json, jl);
            } else ((void (*)(void *, void *, void *, const char *, const char *, size_t))vt[0x40 / 8])(L, &to, &from, dtype, json, jl);
            n++;
        }
        if (n) { lg("PUSH delivered %s session %.36s pctx %.36s -> party listener x%d", type, sid, pc, n); return; }
    }
    for (int i = 0; i < 64; i++) {
        PushReg *r = &g_push[i];
        if (!r->used || !r->cb) continue;
        if (toPctx && r->kind == 2) {
            if (!pc[0]) continue;
            ((pctxcb_t)r->cb)(r->ctx, r->id, pc, 0, NULL, 0, &to, &toOid, NULL, NULL, dtype, json, jl, NULL, 0, r->arg); n++;
        } else if (!toPctx && r->kind == 1) {
            ((pushcb_t)r->cb)(r->ctx, r->id, "sessionManager", 0, &to, &toOid, NULL, NULL, dtype, json, jl, NULL, 0, r->arg); n++;
        }
    }
    lg("PUSH delivered %s session %.36s pctx %.36s -> %d callback(s)", type, sid, pc, n);
}
static void party_hooks(void)
{
    int ok = 0, want = 0;
    #define PHOOK(n, addr, h, o) do { want++; const uint8_t *e_ = (const uint8_t *)(addr); if (!e_) lg("hook %s: NOT FOUND on this firmware", n); \
        else if (e_[0] == 0xff && e_[1] == 0x25 && (reg_init(), !reg_find(e_))) { lg("hook %s: already hooked by an earlier copy", n); ok++; } else ok += install(n, (void *)e_, (void *)(h), (void **)&(o)); } while (0)
    /* 1) np calls imported from libSceNpManager (9.00) - by name, harmless if unused */
    {   int hm = lib("libSceNpManager.sprx");
        PHOOK("Party.sceNpGetState", sym(hm, "sceNpGetState"), h_npst, o_npst);
        PHOOK("Party.sceNpGetAccountIdA", sym(hm, "sceNpGetAccountIdA"), h_npacct, o_npacct);
        PHOOK("Party.sceNpGetOnlineId", sym(hm, "sceNpGetOnlineId"), h_npoid, o_npoid);
        PHOOK("Party.sceNpGetAccountCountryA", sym(hm, "sceNpGetAccountCountryA"), h_npcty, o_npcty);
        PHOOK("Party.sceNpGetUserIdByAccountId", sym(hm, "sceNpGetUserIdByAccountId"), h_npuid, o_npuid); }
    g_pbase = party_base();
    if (!g_pbase) { lg("PARTY daemon image not found - eboot hooks skipped (%d/%d)", ok, want); return; }
    /* 2) debug print = call right after the "localDuid=" message */
    uint8_t *s1 = find_cstr("SessionCache::Init() localDuid=%s"); uint8_t *x1 = s1 ? find_lea(s1, NULL) : NULL;
    uint8_t *dlog = x1 ? next_call(x1, 0x30) : NULL;
    /* 3) signed in lookup = func with "has not signed in to PSN yet" */
    uint8_t *s2 = find_cstr("Specified user[%d] has not signed in to PSN yet.\n"); uint8_t *x2 = s2 ? find_lea(s2, NULL) : NULL;
    uint8_t *look = x2 ? func_start(x2, 0x200) : NULL;
    /* 4) "sceMirandaNpGetState() failed" - call before it = OnUserSignedIn, one before that = GetState */
    uint8_t *s3 = find_cstr("sceMirandaNpGetState() failed"); uint8_t *x3 = s3 ? find_lea(s3, NULL) : NULL, *gst = NULL, *osi = NULL;
    if (!s3) { s3 = mem_find(g_pbase, g_psize, "sceMirandaNpGetState() failed", 29); if (s3) { while (s3 > g_pbase && s3[-1]) s3--; x3 = find_lea(s3, NULL); } }
    if (x3) calls_before(x3, 0x60, &gst, &osi);
    g_onSignedIn = osi;
    lg("PARTY located: debugLog=%#lx signedInLookup=%#lx getState=%#lx onSignedIn=%#lx",
       dlog ? (long)(dlog - g_pbase) : -1L, look ? (long)(look - g_pbase) : -1L, gst ? (long)(gst - g_pbase) : -1L, osi ? (long)(osi - g_pbase) : -1L);
    PHOOK("Party.DebugLog", dlog, h_dlog, o_dlog);
    { static int started; if (!started) { started = 1; OrbisPthread tp; scePthreadCreate(&tp, NULL, push_main, NULL, "psnr_pushdeliver"); } }
    PHOOK("Party.SignedInLookup", look, h_plook, o_plook);
    {   /* login handler = func with the GetState failed message, event loop = the caller that takes a float (frame time) */
        uint8_t *lh = x3 ? func_start(x3, 0x800) : NULL, *ev = NULL;
        if (lh) for (uint8_t *q = g_pbase; q + 5 < g_pbase + g_psize && !ev; q++)
            if (*q == 0xe8 && call_target(q) == lh) {
                uint8_t *f = func_start(q, 0x800);
                if (f) for (int k = 4; k < 0x20; k++) if (f[k] == 0xc5 && f[k + 1] == 0xfa && f[k + 2] == 0x11) { ev = f; break; }
            }
        lg("PARTY located: loginHandler=%#lx eventLoop=%#lx", lh ? (long)(lh - g_pbase) : -1L, ev ? (long)(ev - g_pbase) : -1L);
        PHOOK("Party.EventLoop", ev, h_evloop, o_evloop);
    }
    plist_find_vt();
    /* 5) static miranda (13.02) - wrappers near GetState, told apart by interface slot */
    if (gst && ((gst[0] == 0x55 && gst[1] == 0x48) || (gst[0] == 0xff && gst[1] == 0x25 && reg_find(gst)))) {   /* static wrapper (might be ours already) */
        uint8_t *w[0x70] = {0};
        for (uint8_t *q = gst - 0x400; q <= gst + 0x40; q++) {
            if (!(q[0] == 0x55 && q[1] == 0x48 && q[2] == 0x89 && q[3] == 0xe5) && !(q[0] == 0xff && q[1] == 0x25 && !q[2] && reg_find(q))) continue;   /* ours from older copy, slot bytes further in are fine */
            for (int k = 4; k < 0x30; k++) if (q[k] == 0x48 && q[k + 1] == 0x8b && q[k + 2] == 0x49) { uint8_t slot = q[k + 3]; if (slot < 0x70 && !w[slot]) w[slot] = q; break; }
        }
        lg("PARTY Miranda slots: state=%#lx acct=%#lx oid=%#lx country=%#lx uidByAcct=%#lx", w[0x60] ? (long)(w[0x60] - g_pbase) : -1L,
           w[0x28] ? (long)(w[0x28] - g_pbase) : -1L, w[0x30] ? (long)(w[0x30] - g_pbase) : -1L, w[0x38] ? (long)(w[0x38] - g_pbase) : -1L, w[0x40] ? (long)(w[0x40] - g_pbase) : -1L);
        PHOOK("Party.MirandaGetState", w[0x60], h_mgst, o_mgst);
        PHOOK("Party.MirandaGetAccountId", w[0x28], h_mgacct, o_mgacct);
        PHOOK("Party.MirandaGetOnlineId", w[0x30], h_mgoid, o_mgoid);
        PHOOK("Party.MirandaGetAccountCountry", w[0x38], h_mgcty, o_mgcty);
        PHOOK("Party.MirandaUserIdByAccountId", w[0x40], h_mx2, o_mx2);
    } else lg("PARTY GetState is an import stub here - NP calls covered by the libSceNpManager hooks");
    if (g_psize > 0x162000 && !memcmp(g_pbase + 0x161320, "\x55\x48\x89\xe5", 4) && !memcmp(g_pbase + 0x15bc80, "\x55\x48\x89\xe5\x41\x57\x41\x56\x41\x55", 10)
        && !memcmp(g_pbase + 0x15c020, "\x55\x48\x89\xe5\x48\x83\xec\x10\x48\x8b\x47\x18", 12)) {   /* 9.00 only (DEV diag) */
        PHOOK("Diag.CreateGlPartyReq", g_pbase + 0x161320, h_d1, o_d1);
        PHOOK("Diag.PreCheck", g_pbase + 0x15bc80, h_d2, o_d2);
        PHOOK("Diag.MakeReq", g_pbase + 0x15c020, h_d3, o_d3);
    } else lg("DIAG 9.00 create-path hooks not installed (bytes %02x%02x%02x%02x / %02x%02x / %02x%02x)", g_pbase[0x161320], g_pbase[0x161321], g_pbase[0x161322], g_pbase[0x161323],
              g_pbase[0x15bc80], g_pbase[0x15bc81], g_pbase[0x15c020], g_pbase[0x15c021]);
    if (g_psize > 0x17d000 && !memcmp(g_pbase + 0x163ab0, "\x55\x48\x89\xe5\x41\x57", 6) && !memcmp(g_pbase + 0x17c8f0, "\x55\x48\x89\xe5\x41\x56\x53\xff\xce", 9)) {   /* 9.00 DEV diag 3 */
        PHOOK("Parse.v1Session", g_pbase + 0x163ab0, h_pa, o_pa);
        PHOOK("Parse.Member", g_pbase + 0x169180, h_pb, o_pb);
        PHOOK("Parse.GlSession", g_pbase + 0x17c650, h_pc, o_pc);
        PHOOK("Parse.GlMember", g_pbase + 0x17c8f0, h_pd, o_pd);
        PHOOK("Parse.CreateResp", g_pbase + 0x169e80, h_pe, o_pe);
        PHOOK("Parse.GlMembersKey", g_pbase + 0x17cbb0, h_pf, o_pf);
        PHOOK("Parse.Session162fb0", g_pbase + 0x162fb0, h_pg, o_pg);
    }
    if (g_psize > 0x175000 && !memcmp(g_pbase + 0x15bef0, "\x55\x48\x89\xe5\x41\x57\x41\x56\x41\x55\x41\x54\x53\x50", 14)
        && !memcmp(g_pbase + 0x15e970, "\x55\x48\x89\xe5\x41\x57\x41\x56", 8) && !memcmp(g_pbase + 0x173f20, "\x55\x48\x89\xe5\x41\x57\x41\x56", 8)) {   /* 9.00 DEV diag 2 */
        PHOOK("Diag.PushSetup", g_pbase + 0x15bef0, h_d4, o_d4);
        PHOOK("Diag.FilterStep", g_pbase + 0x15e970, h_d5, o_d5);
        PHOOK("Diag.RunSync", g_pbase + 0x173f20, h_d6, o_d6);
        { int h2 = lib("libSceNpWebApi2.sprx");
          PHOOK("Diag.PushCreateFilter", sym(h2, "sceNpWebApi2PushEventCreateFilter"), h_pf1, o_pf1);
          PHOOK("Diag.PushCreateHandle", sym(h2, "sceNpWebApi2PushEventCreateHandle"), h_pf2, o_pf2);
          PHOOK("Diag.PushCtxIndFilter", sym(h2, "sceNpWebApi2IntPushEventCreateCtxIndFilter"), h_pf3, o_pf3); }
    }
    #undef PHOOK
    lg("PARTY hooks installed: %d/%d", ok, want);
}
#endif
static void *probe_main(void *arg)
{
    (void)arg;
    {   /* keeper loaded us at dashboard start (marker in sandbox) - hook straight away before the home screen
         * asks signed in. loaded by hand later - let it settle first */
        OrbisKernelStat kst;
        int early = sceKernelStat("/Temp/psnr/keeper", &kst) == 0;
#ifdef DAEMON_MODE
        early = 1;
#endif
        sceKernelUsleep(early ? 300 * 1000 : 15 * 1000 * 1000);
    }
    lg("---- psn probe start (fake=%d name='%s' linked user=%#x) ----", g_fake, g_name, g_linkedUser);
    lg("goldhen sdk version %#x", sys_sdk_version());
    {   /* at dashboard start sonys psn libs arent loadable for a bit (0x80020002), wait up to 60s */
        int r = 0, tries = 0;
        /* every lib we hook has to be loadable or those hooks get missed (WebApi2/Http2 are last) */
        static const char *need[] = { "libSceNpManager.sprx", "libSceNpWebApi.sprx", "libSceNpWebApi2.sprx", "libSceHttp.sprx", "libSceHttp2.sprx", "libSceNpCommon.sprx" };
        for (unsigned i = 0; i < sizeof need / sizeof need[0]; i++)
            while (tries < 300 && (int)sceKernelLoadStartModule(need[i], 0, NULL, 0, NULL, &r) < 0) { tries++; sceKernelUsleep(200 * 1000); }
        if (tries) lg("PSN libraries ready after %d ms", tries * 200);
    }
    {   /* heartbeat for the keeper (so it can tell a dashboard restart from the Temp cleanup) */
#ifndef DAEMON_MODE
        extern void *hb_main(void *); OrbisPthread th; scePthreadCreate(&th, NULL, hb_main, NULL, "psnr_psnhb");
#endif
    }
    int hm = lib("libSceNpManager.sprx"), h1 = lib("libSceNpWebApi.sprx"), h2 = lib("libSceNpWebApi2.sprx");
    int hn = lib("libSceNet.sprx"), hh = lib("libSceHttp.sprx"), hh2 = lib("libSceHttp2.sprx");
    int ok = 0, want = 0;
#define HOOK(n, h, s, fn, o) do { want++; ok += install(n, sym(h, s), (void *)fn, (void **)&o); } while (0)
    /* sign in - only if nothing hooked it yet (reboot), otherwise an older copy already fakes it */
    const unsigned char *si = (const unsigned char *)sym(hm, "sceNpManagerIntGetSigninState");
#ifdef DAEMON_MODE
    if (si) {   /* daemon - log only probe might already be on GetSigninState, install anyway (chains) */
#else
    if (si && !(si[0] == 0xff && si[1] == 0x25)) {
#endif
        HOOK("NpManager.GetAccountId", hm, "sceNpManagerIntGetAccountId", h_acct, o_acct);
        { int hu = lib("libSceUserService.sprx"); HOOK("UserService.GetUserName", hu, "sceUserServiceGetUserName", h_uname, o_uname); }
        HOOK("NpManager.GetAccountCountryA", hm, "sceNpManagerIntGetAccountCountryA", h_cntry, o_cntry);
        HOOK("NpManager.GetAccountDateOfBirthA", hm, "sceNpManagerIntGetAccountDateOfBirthA", h_dob, o_dob);
        HOOK("NpManager.GetLastAccountLanguage", hm, "sceNpManagerIntGetLastAccountLanguage", h_lastlang, o_lastlang);
        HOOK("NpManager.GetAccountLanguageA", hm, "sceNpManagerIntGetAccountLanguageA", h_langA, o_langA);
        HOOK("NpManager.GetAccountType", hm, "sceNpManagerIntGetAccountType", h_acctype, o_acctype);
        HOOK("NpManager.GetAccountNpEnv", hm, "sceNpManagerIntGetAccountNpEnv", h_npenv, o_npenv);
        HOOK("NpManager.GetUserIdByAccountId", hm, "sceNpManagerIntGetUserIdByAccountId", h_uidacct, o_uidacct);
        HOOK("NpManager.IsSubAccount", hm, "sceNpManagerIntIsSubAccount", h_issub, o_issub);
        HOOK("NpManager.GetNpIdSdk", hm, "sceNpManagerIntGetNpIdSdk", h_npid, o_npid);
        HOOK("NpManager.GetParentalControlFlag", hm, "sceNpManagerIntGetParentalControlFlag", h_pcflag, o_pcflag);
        HOOK("NpManager.GetParentalControlInfoA", hm, "sceNpManagerIntGetParentalControlInfoA", h_pcinfo, o_pcinfo);
        HOOK("NpManager.GetVshAccessToken", hm, "sceNpManagerIntGetVshAccessToken", h_vshtok, o_vshtok);
        HOOK("NpManager.PfAuth", hm, "sceNpManagerIntPfAuth", h_pfauth, o_pfauth);
        HOOK("NpManager.UpdateVshAccessToken", hm, "sceNpManagerIntUpdateVshAccessToken", h_updtok, o_updtok);
        HOOK("WebApi.CreateContextA", h1, "sceNpWebApiCreateContextA", h_w1ctxA, o_w1ctxA);
        HOOK("WebApi2.CreateUserContext", h2, "sceNpWebApi2CreateUserContext", h_w2uctx, o_w2uctx);
#ifdef DAEMON_MODE   /* party daemon only, shell uses these for real */
        HOOK("Push2.CreateUserContext", hm, "sceNpPush2CreateUserContext", h_p2ctx, o_p2ctx);
        HOOK("Push2.DeleteUserContext", hm, "sceNpPush2DeleteUserContext", h_p2del, o_p2del);
        HOOK("Push2.WaitCallback", hm, "sceNpPush2WaitCallback", h_p2wait, o_p2wait);
        HOOK("Push2.Init", hm, "sceNpPush2Init", h_p2init, o_p2init);
        HOOK("WebApi2.PushRegisterCallback", h2, "sceNpWebApi2PushEventRegisterCallback", h_pregcb, o_pregcb);
        HOOK("WebApi2.PushUnregisterCallback", h2, "sceNpWebApi2PushEventUnregisterCallback", h_punregcb, o_punregcb);
        HOOK("WebApi2.PushCreatePushContext", h2, "sceNpWebApi2PushEventCreatePushContext", h_pcreatectx, o_pcreatectx);
        HOOK("WebApi2.PushDeletePushContext", h2, "sceNpWebApi2PushEventDeletePushContext", h_pdelctx, o_pdelctx);
        HOOK("WebApi2.PushStartPushContextCallback", h2, "sceNpWebApi2PushEventStartPushContextCallback", h_pstartctx, o_pstartctx);
        HOOK("WebApi2.PushRegisterPushContextCallback", h2, "sceNpWebApi2PushEventRegisterPushContextCallback", h_pregpctx, o_pregpctx);
        HOOK("WebApi2.PushUnregisterPushContextCallback", h2, "sceNpWebApi2PushEventUnregisterPushContextCallback", h_punregpctx, o_punregpctx);
#endif
    } else lg("sign-in already faked by an earlier copy - not re-hooking NpManager");
    /* online ids always hooked (chained copy runs first) so every who am i = psnr name */
    HOOK("NpManager.GetOnlineIdSdk", hm, "sceNpManagerIntGetOnlineIdSdk", h_oidSdk, o_oidSdk);
    HOOK("NpManager.GetOnlineIdInternal", hm, "sceNpManagerIntGetOnlineIdInternal", h_oidInt, o_oidInt);
    /* piece 1 - answer the profile request (status/read/delete first, then the entry points) */
    HOOK("WebApi.GetHttpStatusCode", h1, "sceNpWebApiGetHttpStatusCode", h_w1status, o_w1status);
    HOOK("WebApi.ReadData", h1, "sceNpWebApiReadData", h_w1read, o_w1read);
    HOOK("WebApi.DeleteRequest", h1, "sceNpWebApiDeleteRequest", h_w1del, o_w1del);
    HOOK("WebApi.SendRequest2", h1, "sceNpWebApiSendRequest2", h_w1send2, o_w1send2);
    HOOK("WebApi.SendRequest", h1, "sceNpWebApiSendRequest", h_w1send, o_w1send);
    HOOK("WebApi.CreateRequest", h1, "sceNpWebApiCreateRequest", h_w1req, o_w1req);
    HOOK("WebApi.CreateContext", h1, "sceNpWebApiCreateContext", h_w1ctx, o_w1ctx);
    /* diag for friends / messages */
    {   /* id mapper is in one of the two psn libs */
        int hcom = lib("libSceNpCommon.sprx");
        void *f1 = sym(hm, "sceNpIdMapperAccountIdToOnlineId"); if (!f1) f1 = sym(hcom, "sceNpIdMapperAccountIdToOnlineId");
        void *f2 = sym(hm, "sceNpIdMapperOnlineIdToAccountId"); if (!f2) f2 = sym(hcom, "sceNpIdMapperOnlineIdToAccountId");
        void *f3 = sym(hm, "sceNpIdMapperAccountIdToNpId"); if (!f3) f3 = sym(hcom, "sceNpIdMapperAccountIdToNpId");
        want += 3;
        ok += install("IdMapper.AccountIdToOnlineId", f1, (void *)h_ida2o, (void **)&o_ida2o);
        ok += install("IdMapper.OnlineIdToAccountId", f2, (void *)h_ido2a, (void **)&o_ido2a);
        ok += install("IdMapper.AccountIdToNpId", f3, (void *)h_ida2n, (void **)&o_ida2n);
    }
    HOOK("WebApi2.SendRequest", h2, "sceNpWebApi2SendRequest", h_w2send, o_w2send);
    HOOK("WebApi2.ReadData", h2, "sceNpWebApi2ReadData", h_w2read, o_w2read);
    HOOK("WebApi2.DeleteRequest", h2, "sceNpWebApi2DeleteRequest", h_w2del, o_w2del);
    HOOK("WebApi2.AbortRequest", h2, "sceNpWebApi2AbortRequest", h_w2abort, o_w2abort);
    HOOK("WebApi2.CreateRequest", h2, "sceNpWebApi2CreateRequest", h_w2req, o_w2req);
#ifdef DAEMON_MODE
    HOOK("WebApi2.IntCreateRequest", h2, "sceNpWebApi2IntCreateRequest", h_w2ireq, o_w2ireq);
#endif
    HOOK("WebApi2.DeleteUserContext", h2, "sceNpWebApi2DeleteUserContext", h_w2delctx, o_w2delctx);
    HOOK("WebApi2.AddHttpRequestHeader", h2, "sceNpWebApi2AddHttpRequestHeader", h_w2hdr, o_w2hdr);
    HOOK("WebApi2.SetRequestTimeout", h2, "sceNpWebApi2SetRequestTimeout", h_w2tmo, o_w2tmo);
    HOOK("Net.ResolverStartNtoa", hn, "sceNetResolverStartNtoa", h_dns, o_dns);
    HOOK("Http.CreateConnectionWithURL", hh, "sceHttpCreateConnectionWithURL", h_hconn, o_hconn);
    HOOK("Http.CreateRequestWithURL", hh, "sceHttpCreateRequestWithURL", h_hreq, o_hreq);
    HOOK("Http2.CreateRequestWithURL", hh2, "sceHttp2CreateRequestWithURL", h_h2req, o_h2req);
#ifdef DAEMON_MODE
    if (si)
#else
    if (si && !(si[0] == 0xff && si[1] == 0x25))
#endif
        HOOK("NpManager.GetSigninState", hm, "sceNpManagerIntGetSigninState", h_signin, o_signin);   /* last - turns sign in on */
    lg("hooks installed: %d/%d - open your Profile now", ok, want);
#ifdef DAEMON_MODE
    { int hmx = lib("libSceNpManager.sprx"); sceNpManagerIntGetAccountId_p = (int (*)(int, uint64_t *))sym(hmx, "sceNpManagerIntGetAccountId"); }
    party_hooks();
#endif
    { OrbisPthread tp; scePthreadCreate(&tp, NULL, portal_main, NULL, "psnr_psnportal"); }
#if !defined(DAEMON_MODE) && !defined(MONO_MODE) && !defined(CORE_MODE) && !defined(TRACE_MODE)
    { OrbisPthread tr; scePthreadCreate(&tr, NULL, relay_main, NULL, "psnr_psnrelay"); }
#endif
    return NULL;
}

#ifdef MDIS_MODE
/* ---- method disasm helper: dump compiled code of named c# methods + resolve call targets ---- */
extern void *mono_get_root_domain(void);
extern void *mono_thread_attach(void *);
extern void  mono_assembly_foreach(void (*fn)(void *, void *), void *user);
extern void *mono_assembly_get_image(void *);
extern const char *mono_image_get_name(void *);
extern void *mono_class_from_name(void *, const char *, const char *);
extern void *mono_class_get_methods(void *, void **);
extern const char *mono_method_get_name(void *);
extern void *mono_compile_method(void *);
extern void *mono_jit_info_table_find(void *, void *);
extern void *mono_jit_info_get_code_start(void *);
extern int   mono_jit_info_get_code_size(void *);
extern void *mono_jit_info_get_method(void *);
extern char *mono_method_full_name(void *, int);
extern void  mono_free(void *);
#define MDIS_LIST UD "/GoldHEN/mdis.txt"
#define MDIS_DIR  UD "/GoldHEN/mdis"
static void *g_dom;
static const char *g_wantImg; static void *g_foundImg;
static void md_find(void *asmb, void *u)
{
    (void)u;
    void *img = mono_assembly_get_image(asmb);
    const char *n = img ? mono_image_get_name(img) : NULL;
    if (n && g_wantImg && !strcmp(n, g_wantImg)) g_foundImg = img;
}
static void name_of(void *addr, char *out, size_t cap)
{
    out[0] = 0;
    void *ji = mono_jit_info_table_find(g_dom, addr);
    if (!ji) { snprintf(out, cap, "?"); return; }
    void *m = mono_jit_info_get_method(ji);
    char *fn = m ? mono_method_full_name(m, 1) : NULL;
    long off = (long)((char *)addr - (char *)mono_jit_info_get_code_start(ji));
    snprintf(out, cap, "%s+%#lx", fn ? fn : "?", off);
    if (fn) mono_free(fn);
}
/* follow "jmp [rip+x]" (aot plt) once */
static void *follow(void *t)
{
    const unsigned char *p = (const unsigned char *)t;
    void *b = NULL, *e = NULL; int pr = 0;
    if (sceKernelQueryMemoryProtection(t, &b, &e, &pr) != 0 || !(pr & 1)) return t;
    if (p[0] == 0xff && p[1] == 0x25) { int32_t d; memcpy(&d, p + 2, 4); void **slot = (void **)(p + 6 + d); if (sceKernelQueryMemoryProtection(slot, &b, &e, &pr) == 0 && (pr & 1)) return *slot; }
    return t;
}
static void dump_method(void *m, const char *tag)
{
    void *code = mono_compile_method(m);
    void *ji = code ? mono_jit_info_table_find(g_dom, code) : NULL;
    if (!ji) { lg("mdis %s: no jit info", tag); return; }
    unsigned char *st = (unsigned char *)mono_jit_info_get_code_start(ji);
    int sz = mono_jit_info_get_code_size(ji);
    if (sz <= 0 || sz > 64 * 1024) { lg("mdis %s: odd size %d", tag, sz); return; }
    char path[160]; snprintf(path, sizeof path, MDIS_DIR "/%s.bin", tag);
    int fd = sceKernelOpen(path, 0x601, 0666); if (fd >= 0) { sceKernelWrite(fd, st, (size_t)sz); sceKernelClose(fd); }
    snprintf(path, sizeof path, MDIS_DIR "/%s.calls.txt", tag);
    fd = sceKernelOpen(path, 0x601, 0666);
    char line[600], nm[400];
    int n = snprintf(line, sizeof line, "start=%p size=%d\n", (void *)st, sz); if (fd >= 0) sceKernelWrite(fd, line, (size_t)n);
    for (int i = 0; i + 5 <= sz; i++) {
        if (st[i] != 0xe8) continue;                         /* call rel32 (byte scan, checked on pc) */
        int32_t rel; memcpy(&rel, st + i + 1, 4);
        void *t = st + i + 5 + rel;
        void *b = NULL, *e = NULL; int pr = 0;
        if (sceKernelQueryMemoryProtection(t, &b, &e, &pr) != 0 || !(pr & 4)) continue;   /* has to be executable */
        void *real = follow(t);
        name_of(real, nm, sizeof nm);
        n = snprintf(line, sizeof line, "+%#x call %p -> %p %s\n", i, t, real, nm);
        if (fd >= 0) sceKernelWrite(fd, line, (size_t)n);
    }
    if (fd >= 0) sceKernelClose(fd);
    lg("mdis %s: %d bytes at %p dumped", tag, sz, (void *)st);
}
static void *mdis_main(void *arg)
{
    (void)arg;
    sceKernelUsleep(1000 * 1000);
    g_dom = mono_get_root_domain(); if (!g_dom) return NULL;
    mono_thread_attach(g_dom);
    sceKernelMkdir(MDIS_DIR, 0777);
    char buf[2048] = { 0 };
    int fd = sceKernelOpen(MDIS_LIST, 0, 0);
    if (fd < 0) { lg("mdis: no %s", MDIS_LIST); return NULL; }
    int n = sceKernelRead(fd, buf, sizeof buf - 1); sceKernelClose(fd);
    if (n <= 0) return NULL;
    buf[n] = 0;
    /* each line Image|Namespace|Class|Method (all overloads) */
    for (char *ln = buf; ln && *ln; ) {
        char *nx = strchr(ln, '\n'); if (nx) *nx++ = 0;
        char *f[4] = { 0 }; int k = 0; char *q = ln;
        while (k < 4 && q) { f[k++] = q; q = strchr(q, '|'); if (q) *q++ = 0; }
        for (int i = 0; i < k; i++) { char *r = strchr(f[i], '\r'); if (r) *r = 0; }
        if (k == 4) {
            g_wantImg = f[0]; g_foundImg = NULL; mono_assembly_foreach(md_find, NULL);
            void *kl = g_foundImg ? mono_class_from_name(g_foundImg, f[1], f[2]) : NULL;
            if (!kl) lg("mdis: class %s.%s not found in %s", f[1], f[2], f[0]);
            void *it = NULL, *m; int ov = 0;
            while (kl && (m = mono_class_get_methods(kl, &it))) {
                if (strcmp(mono_method_get_name(m), f[3])) continue;
                char tag[120]; snprintf(tag, sizeof tag, "%s.%s_%d", f[2], f[3], ov++);
                dump_method(m, tag);
            }
        }
        ln = nx;
    }
    lg("mdis done");
    return NULL;
}
#endif

#ifdef MTRACE_MODE
/* ---- c# method tracer: every method of the friend lib work classes, logged on entry ---- */
extern void *mono_get_root_domain(void);
extern void *mono_thread_attach(void *);
extern void *mono_image_loaded(const char *);
extern void  mono_assembly_foreach(void (*fn)(void *, void *), void *user);
extern void *mono_assembly_get_image(void *);
extern const char *mono_image_get_name(void *);
extern int   mono_image_get_table_rows(void *, int);
extern void *mono_class_get(void *, uint32_t);
extern const char *mono_class_get_name(void *);
extern const char *mono_class_get_namespace(void *);
extern void *mono_class_get_methods(void *, void **);
extern const char *mono_method_get_name(void *);
extern void *mono_compile_method(void *);
extern unsigned mono_method_get_flags(void *, unsigned *);
extern void *mono_class_from_name(void *, const char *, const char *);
#define MT_MAX 700
extern unsigned char xp_stub_pool[];
static const char *mt_cls[MT_MAX], *mt_meth[MT_MAX];
static atomic_int mt_calls[MT_MAX];
__attribute__((used)) static void t_mpre(int idx)
{
    if (idx < 0 || idx >= MT_MAX) return;
    int c = atomic_fetch_add(&mt_calls[idx], 1);
    if (c < 3) lg("M %s::%s%s", mt_cls[idx], mt_meth[idx], c == 2 ? "  (further calls not logged)" : "");
}
/* pre only stub - save all arg regs (+ monos rax/r10/r11 and xmm0-7), log, restore, jump on */
static int build_mstub(unsigned char *b, int idx, uint64_t orig)
{
    int o = 0;
    static const unsigned char push[] = { 0x57,0x56,0x52,0x51,0x41,0x50,0x41,0x51,0x50,0x41,0x52,0x41,0x53 };   /* rdi rsi rdx rcx r8 r9 rax r10 r11 */
    static const unsigned char pop[]  = { 0x41,0x5b,0x41,0x5a,0x58,0x41,0x59,0x41,0x58,0x59,0x5a,0x5e,0x5f };
    memcpy(b + o, push, sizeof push); o += sizeof push;                       /* rsp = 0 mod 16 */
    o = emit_bytes(b, o, "\x48\x81\xec\x80\x00\x00\x00", 7);                  /* sub rsp,128 */
    for (int x = 0; x < 8; x++) { b[o++] = 0xf3; b[o++] = 0x0f; b[o++] = 0x7f; b[o++] = (unsigned char)(0x44 | (x << 3)); b[o++] = 0x24; b[o++] = (unsigned char)(x * 16); }
    o = emit_u8(b, o, 0xbf); o = emit_imm32(b, o, (uint32_t)idx);
    o = emit_bytes(b, o, "\x48\xb8", 2); o = emit_imm64(b, o, (uint64_t)t_mpre);
    o = emit_bytes(b, o, "\xff\xd0", 2);
    for (int x = 0; x < 8; x++) { b[o++] = 0xf3; b[o++] = 0x0f; b[o++] = 0x6f; b[o++] = (unsigned char)(0x44 | (x << 3)); b[o++] = 0x24; b[o++] = (unsigned char)(x * 16); }
    o = emit_bytes(b, o, "\x48\x81\xc4\x80\x00\x00\x00", 7);                  /* add rsp,128 */
    memcpy(b + o, pop, sizeof pop); o += sizeof pop;
    o = emit_bytes(b, o, "\xff\x25\x00\x00\x00\x00", 6); o = emit_imm64(b, o, orig);
    return o;
}
static int mt_wanted(const char *n)
{
    static const char *k[] = { "Job", "Client", "Request", "Cache", "Generator", "Parser", "Serializer", "Converter", "Accessor", "Manager", "Profile", "WebApi", "Dispatcher", "Base", NULL };
    for (int i = 0; k[i]; i++) if (strstr(n, k[i])) return 1;
    return 0;
}
/* set 1 = friend lib work classes, set 2 = all of sonys psn wrapper assemblies */
#if defined(MT_LIST)
static const char *MT_IMAGES[] = { "app", NULL };   /* list mode - shells main assembly */
#define MT_FILTER 0
#elif defined(MT_SET2)
static const char *MT_IMAGES[] = { "Sce.Vsh.Np.Webapi", "Sce.Vsh.Np.Webapi2", "Sce.Vsh.Np.Common", NULL };
#define MT_FILTER 0
#else
static const char *MT_IMAGES[] = { "Sce.Vsh.Friend", NULL };
#define MT_FILTER 1
#endif
static void *g_mtImg[8];
static void mt_find(void *asmb, void *u)
{
    (void)u;
    void *img = mono_assembly_get_image(asmb);
    const char *n = img ? mono_image_get_name(img) : NULL;
    for (int i = 0; n && MT_IMAGES[i]; i++) if (!strcmp(n, MT_IMAGES[i])) g_mtImg[i] = img;
}
#ifdef MT_LIST
static const char *g_mtWant; static void *g_mtFound;
static void mt_find_named(void *asmb, void *u)
{
    (void)u; void *img = mono_assembly_get_image(asmb); const char *n = img ? mono_image_get_name(img) : NULL;
    if (n && g_mtWant && !strcmp(n, g_mtWant)) g_mtFound = img;
}
#endif
static void *mtrace_main(void *arg)
{
    (void)arg;
    sceKernelUsleep(2 * 1000 * 1000);
    void *dom = mono_get_root_domain();
    if (!dom) { lg("mtrace: no root domain"); return NULL; }
    mono_thread_attach(dom);
    mono_assembly_foreach(mt_find, NULL);
    int n = 0, ok = 0, skipped = 0;
#ifdef MT_LIST
    /* list mode - only methods in /user/data/GoldHEN/mtrace.txt ("Namespace|Class|Method", image Sce.Vsh.Friend) */
    {
        char lb[4096] = { 0 }; int fd = sceKernelOpen(UD "/GoldHEN/mtrace.txt", 0, 0), ln = 0;
        if (fd >= 0) { ln = (int)sceKernelRead(fd, lb, sizeof lb - 1); sceKernelClose(fd); }
        if (ln <= 0) { lg("mtrace(list): no list"); return NULL; }
        lb[ln] = 0;
        void *mtimg = g_mtImg[0];
        for (char *L = lb; L && *L; ) {
            char *nx = strchr(L, '\n'); if (nx) *nx++ = 0;
            if (L[0] == '@') {   /* "@ImageName" switches assembly for the lines after */
                char *r = strchr(L, '\r'); if (r) *r = 0;
                g_mtWant = L + 1; g_mtFound = NULL; mono_assembly_foreach(mt_find_named, NULL);
                mtimg = g_mtFound; if (!mtimg) lg("mtrace(list): image %s not loaded", L + 1);
                L = nx; continue;
            }
            char *f1 = L, *f2 = strchr(f1, '|'), *f3 = f2 ? strchr(f2 + 1, '|') : NULL;
            if (f2 && f3) {
                *f2++ = 0; *f3++ = 0; char *r = strchr(f3, '\r'); if (r) *r = 0;
                void *k = mtimg ? mono_class_from_name(mtimg, f1, f2) : NULL;
                if (!k) { lg("mtrace(list): class %s.%s not found", f1, f2); }
                void *it = NULL, *m;
                while (k && (m = mono_class_get_methods(k, &it)) && n < MT_MAX) {
                    if (strcmp(f3, "*") && strcmp(mono_method_get_name(m), f3)) continue;
                    unsigned iflags = 0, fl = mono_method_get_flags(m, &iflags);
                    if ((fl & 0x0400) || (iflags & 3) == 3 || (fl & 0x2000)) continue;
                    void *code = mono_compile_method(m);
                    const unsigned char *tb = (const unsigned char *)code;
                    if (!code || (tb[0] == 0xff && tb[1] == 0x25)) { skipped++; continue; }
                    uint64_t orig = (uint64_t)(xp_tramp_pool + 128 * g_poolUsed);
                    mt_cls[n] = mono_class_get_name(k); mt_meth[n] = mono_method_get_name(m);
                    unsigned char stub[256]; memset(stub, 0xcc, sizeof stub);
                    int sl = build_mstub(stub, n, orig);
                    unsigned char *slot = xp_stub_pool + 256 * n;
                    void *dummy;
                    if (sl <= 256 && kwrite(slot, stub, (uint64_t)sl) && install(mt_meth[n], code, slot, &dummy)) ok++; else skipped++;
                    n++;
                }
            }
            L = nx;
        }
        lg("mtrace installed: %d listed methods hooked, %d skipped", ok, skipped);
        return NULL;
    }
#endif
    for (int im = 0; MT_IMAGES[im]; im++) {
    void *img = g_mtImg[im];
    if (!img) { lg("mtrace: image %s not loaded", MT_IMAGES[im]); continue; }
    int rows = mono_image_get_table_rows(img, 2);
    lg("---- mtrace: %s, %d types ----", MT_IMAGES[im], rows);
    for (int r = 1; r <= rows && n < MT_MAX; r++) {
        void *k = mono_class_get(img, 0x02000000u | (uint32_t)r);
        const char *cn = k ? mono_class_get_name(k) : NULL;
        if (!cn || (MT_FILTER && !mt_wanted(cn))) continue;
        void *it = NULL, *m;
        while ((m = mono_class_get_methods(k, &it)) && n < MT_MAX) {
            unsigned iflags = 0, fl = mono_method_get_flags(m, &iflags);
            if (fl & 0x0400) continue;                       /* abstract */
            if ((iflags & 0x0003) == 0x0003) continue;       /* runtime implemented (delegate ctor/Invoke) - shared code */
            if (fl & 0x2000) continue;                       /* pinvoke decl */
            void *code = mono_compile_method(m);
            if (!code) { skipped++; continue; }
            const unsigned char *tb = (const unsigned char *)code;
            if (tb[0] == 0xff && tb[1] == 0x25) { skipped++; continue; }   /* already hooked / shared - dont stack hooks */
            uint64_t orig = (uint64_t)(xp_tramp_pool + 128 * g_poolUsed);
            mt_cls[n] = cn; mt_meth[n] = mono_method_get_name(m);
            unsigned char stub[256]; memset(stub, 0xcc, sizeof stub);
            int sl = build_mstub(stub, n, orig);
            if (sl > 256) { lg("mtrace: stub too big (%d)", sl); return NULL; }
            unsigned char *slot = xp_stub_pool + 256 * n;
            if (!kwrite(slot, stub, (uint64_t)sl)) { skipped++; continue; }
            void *dummy;
            if (install(mt_meth[n], code, slot, &dummy)) ok++; else skipped++;
            n++;
        }
    }
    }
    lg("mtrace installed: %d methods hooked, %d skipped - open Profile and Friends now", ok, skipped);
    return NULL;
}
#endif

#ifdef HTTP_MODE
/* ---- plain http the old friend lib uses: log host, path, headers, result ---- */
#define NCONN 64
static struct { int id; char host[96]; char scheme[8]; } g_conn[NCONN];
static struct { int id; int conn; char path[256]; } g_req[NCONN];
static atomic_int c_http;
static const char *conn_host(int c) { for (int i = 0; i < NCONN; i++) if (g_conn[i].id == c && g_conn[i].host[0]) return g_conn[i].host; return "?"; }
static int (*o_hc)(int, const char *, const char *, uint16_t, int);
static int h_hc(int tmpl, const char *host, const char *scheme, uint16_t port, int ka)
{
    int rc = o_hc(tmpl, host, scheme, port, ka);
    if (rc > 0) { int k = rc % NCONN; g_conn[k].id = rc; snprintf(g_conn[k].host, sizeof g_conn[k].host, "%s", host ? host : ""); snprintf(g_conn[k].scheme, sizeof g_conn[k].scheme, "%s", scheme ? scheme : ""); }
    if (atomic_fetch_add(&c_http, 1) < 400) lg("H connect %s://%s:%u -> %#x", scheme ? scheme : "?", host ? host : "?", port, rc);
    return rc;
}
static void note_req(int rc, int conn, const char *path)
{
    if (rc <= 0) return;
    int k = rc % NCONN; g_req[k].id = rc; g_req[k].conn = conn; snprintf(g_req[k].path, sizeof g_req[k].path, "%s", path ? path : "");
}
static int (*o_hr)(int, int, const char *, uint64_t);
static int h_hr(int conn, int m, const char *path, uint64_t cl)
{
    int rc = o_hr(conn, m, path, cl); note_req(rc, conn, path);
    if (atomic_fetch_add(&c_http, 1) < 400) lg("H request m=%d %s%s -> %#x", m, conn_host(conn), path ? path : "?", rc);
    return rc;
}
static int (*o_hr2)(int, const char *, const char *, uint64_t);
static int h_hr2(int conn, const char *m, const char *path, uint64_t cl)
{
    int rc = o_hr2(conn, m, path, cl); note_req(rc, conn, path);
    if (atomic_fetch_add(&c_http, 1) < 400) lg("H request2 %s %s%s -> %#x", m ? m : "?", conn_host(conn), path ? path : "?", rc);
    return rc;
}
static int (*o_hru2)(int, const char *, const char *, uint64_t);
static int h_hru2(int conn, const char *m, const char *url, uint64_t cl)
{
    int rc = o_hru2(conn, m, url, cl); note_req(rc, conn, url);
    if (atomic_fetch_add(&c_http, 1) < 400) lg("H requestURL2 %s %s -> %#x", m ? m : "?", url ? url : "?", rc);
    return rc;
}
static int (*o_hhdr)(int, const char *, const char *, uint32_t);
static int h_hhdr(int req, const char *name, const char *val, uint32_t mode)
{
    int rc = o_hhdr(req, name, val, mode);
    if (atomic_fetch_add(&c_http, 1) < 400) {
        int auth = name && (strstr(name, "uthoriz") || strstr(name, "ookie"));
        lg("H   header req=%#x %s: %.120s", req, name ? name : "?", auth ? "(hidden)" : (val ? val : ""));
    }
    return rc;
}
static int (*o_hsend)(int, const void *, uint64_t);
static int h_hsend(int req, const void *d, uint64_t n)
{
    int rc = o_hsend(req, d, n);
    const char *path = "?"; for (int i = 0; i < NCONN; i++) if (g_req[i].id == req) { path = g_req[i].path; break; }
    if (atomic_fetch_add(&c_http, 1) < 400) lg("H send req=%#x %s body=%llu -> %#x", req, path, (unsigned long long)n, rc);
    return rc;
}
static void *http_main(void *arg)
{
    (void)arg;
    sceKernelUsleep(1000 * 1000);
    int hh = lib("libSceHttp.sprx");
    int ok = 0;
    ok += install("Http.CreateConnection", sym(hh, "sceHttpCreateConnection"), (void *)h_hc, (void **)&o_hc);
    ok += install("Http.CreateRequest", sym(hh, "sceHttpCreateRequest"), (void *)h_hr, (void **)&o_hr);
    ok += install("Http.CreateRequest2", sym(hh, "sceHttpCreateRequest2"), (void *)h_hr2, (void **)&o_hr2);
    ok += install("Http.CreateRequestWithURL2", sym(hh, "sceHttpCreateRequestWithURL2"), (void *)h_hru2, (void **)&o_hru2);
    ok += install("Http.AddRequestHeader", sym(hh, "sceHttpAddRequestHeader"), (void *)h_hhdr, (void **)&o_hhdr);
    ok += install("Http.SendRequest", sym(hh, "sceHttpSendRequest"), (void *)h_hsend, (void **)&o_hsend);
    lg("http hooks installed: %d/6 - open Profile and Friends now", ok);
    return NULL;
}
#endif

#ifdef CORE_MODE
/* ---- shellcore log only: what the psn manager really tells ShellCore/LoginMgr ---- */
static int (*o_vshst)(int, int *);
static int (*o_cintst)(int, int *);
static atomic_int c_core;
static int h_vshst(int user, int *st)
{
    int rc = o_vshst(user, st);
    if (atomic_fetch_add(&c_core, 1) < 300) lg("CORE VshGetSigninState user=%#x rc=%#x state=%d", user, rc, st ? *st : -1);
    return rc;
}
static int h_cintst(int user, int *st)
{
    int rc = o_cintst(user, st);
    if (atomic_fetch_add(&c_core, 1) < 300) lg("CORE IntGetSigninState user=%#x rc=%#x state=%d", user, rc, st ? *st : -1);
    return rc;
}
/* log only - every web api request, http connection and dns lookup in shellcore (party, sessions etc) */
static int (*oc_w1req)(int, const char *, const char *, int, void *, int64_t *);
static int hc_w1req(int ctx, const char *g, const char *p, int m, void *x, int64_t *id)
{ int rc = oc_w1req(ctx, g, p, m, x, id); if (atomic_fetch_add(&c_core, 1) < 600) lg("CORE WebApi.CreateRequest m=%d %s%s -> %#x", m, g ? g : "", p ? p : "", rc); return rc; }
static int (*oc_w2req)(int, const char *, const char *, const char *, void *, int64_t *);
static int hc_w2req(int ctx, const char *g, const char *p, const char *m, void *x, int64_t *id)
{ int rc = oc_w2req(ctx, g, p, m, x, id); if (atomic_fetch_add(&c_core, 1) < 600) lg("CORE WebApi2.CreateRequest %s %s%s -> %#x", m ? m : "?", g ? g : "", p ? p : "", rc); return rc; }
static int (*oc_hconn)(int, const char *, int);
static int hc_hconn(int t, const char *u, int k)
{ int rc = oc_hconn(t, u, k); if (atomic_fetch_add(&c_core, 1) < 600) lg("CORE HTTP connect %s -> %#x", u ? u : "?", rc); return rc; }
static int (*oc_h2req)(int, const char *, const char *, uint64_t);
static int hc_h2req(int t, const char *m, const char *u, uint64_t cl)
{ int rc = oc_h2req(t, m, u, cl); if (atomic_fetch_add(&c_core, 1) < 600) lg("CORE HTTP2 %s %s -> %#x", m ? m : "?", u ? u : "?", rc); return rc; }
static int (*oc_dns)(int, const char *, void *, int, int, int);
static int hc_dns(int r, const char *h, void *a, int t, int re, int f)
{ int rc = oc_dns(r, h, a, t, re, f); if (atomic_fetch_add(&c_core, 1) < 600) lg("CORE DNS %s -> %#x", h ? h : "?", rc); return rc; }
static void *core_main(void *arg)
{
    (void)arg;
    sceKernelUsleep(1000 * 1000);
    lg("---- psn core probe (log only) ----");
    int hm = lib("libSceNpManager.sprx");
    int ok = 0;
    ok += install("Core.VshGetSigninState", sym(hm, "sceNpManagerVshGetSigninState"), (void *)h_vshst, (void **)&o_vshst);
    ok += install("Core.IntGetSigninState", sym(hm, "sceNpManagerIntGetSigninState"), (void *)h_cintst, (void **)&o_cintst);
    int h1 = lib("libSceNpWebApi.sprx"), h2 = lib("libSceNpWebApi2.sprx"), hh = lib("libSceHttp.sprx"), hh2 = lib("libSceHttp2.sprx"), hn = lib("libSceNet.sprx");
    ok += install("Core.WebApi.CreateRequest", sym(h1, "sceNpWebApiCreateRequest"), (void *)hc_w1req, (void **)&oc_w1req);
    ok += install("Core.WebApi2.CreateRequest", sym(h2, "sceNpWebApi2CreateRequest"), (void *)hc_w2req, (void **)&oc_w2req);
    ok += install("Core.Http.CreateConnectionWithURL", sym(hh, "sceHttpCreateConnectionWithURL"), (void *)hc_hconn, (void **)&oc_hconn);
    ok += install("Core.Http2.CreateRequestWithURL", sym(hh2, "sceHttp2CreateRequestWithURL"), (void *)hc_h2req, (void **)&oc_h2req);
    ok += install("Core.Net.ResolverStartNtoa", sym(hn, "sceNetResolverStartNtoa"), (void *)hc_dns, (void **)&oc_dns);
    lg("core hooks installed: %d/7 (log only)", ok);
    return NULL;
}
#endif

#ifdef MONO_MODE
/* ---- c# hooks: profile web view (SharedWebView in app.exe) ---- */
extern void *mono_get_root_domain(void);
extern void *mono_thread_attach(void *);
extern void  mono_assembly_foreach(void (*fn)(void *, void *), void *user);
extern void *mono_assembly_get_image(void *);
extern const char *mono_image_get_name(void *);
extern void *mono_class_from_name(void *, const char *, const char *);
extern void *mono_class_get_method_from_name(void *, const char *, int);
extern void *mono_compile_method(void *);
extern char *mono_string_to_utf8(void *);
extern void *mono_string_new(void *, const char *);
extern void  mono_free(void *);

#define REDIRECT_PATH UD "/GoldHEN/psnprobe.redirect"
static atomic_int c_web;
static void mstr(void *ms, char *out, size_t cap)
{
    out[0] = 0;
    if (!ms) { snprintf(out, cap, "(null)"); return; }
    char *u = mono_string_to_utf8(ms);
    if (u) { snprintf(out, cap, "%s", u); mono_free(u); }
}
static int our_host(const char *h) { return h && (strstr(h, "example.com") != NULL); }

/* SharedWebView.LoadLocation(appUrl, locationUrl, pageId, pageOption, isNewSession, lastValidLocationUrl, returnValue) */
static void (*o_wvload)(void *, void *, void *, uint64_t, void *, int, void *, void *);
static void h_wvload(void *self, void *app, void *loc, uint64_t pid, void *opt, int fresh, void *last, void *ret)
{
    char a[400], l[400]; mstr(app, a, sizeof a); mstr(loc, l, sizeof l);
    lg("WEB LoadLocation app=%s loc=%s page=%llu new=%d", a, l, (unsigned long long)pid, fresh & 1);
    char red[300] = { 0 };
    int fd = sceKernelOpen(REDIRECT_PATH, 0, 0);
    if (fd >= 0) { int n = sceKernelRead(fd, red, sizeof red - 1); sceKernelClose(fd); if (n > 0) { red[n] = 0; for (int i = 0; i < n; i++) if (red[i] == '\r' || red[i] == '\n') { red[i] = 0; break; } } else red[0] = 0; }
    if (red[0] && strstr(a, "/friday/")) {
        void *ns = mono_string_new(mono_get_root_domain(), red);
        if (ns) { lg("WEB   -> app redirected to %s", red); app = ns; }
    }
    /* no app url = shell gets it from sonys urlconfig which needs sonys server (fails with dns blocked).
     * profile locations get our hosted profile app instead */
    else if (!a[0] && (!strncmp(l, "pspr:", 5) || !strncmp(l, "psnsint:userprofile", 19)) && ({ int fu = -1; sceUserServiceGetForegroundUser(&fu) == 0 && is_linked(fu); })) {
        void *ns = mono_string_new(mono_get_root_domain(), "https://example.com/profile/?feature:enableDisplayOldOnlineId=true");
        if (ns) { lg("WEB   -> profile app set to PsnR (no urlconfig needed)"); app = ns; }
    }
    o_wvload(self, app, loc, pid, opt, fresh, last, ret);
}
/* SharedWebView.OnFailedLoad(int error, string message, FailLoadType type, string errorUrl) */
static void (*o_wvfail)(void *, int, void *, int, void *);
static void h_wvfail(void *self, int err, void *msg, int type, void *url)
{
    char m[300], u[400]; mstr(msg, m, sizeof m); mstr(url, u, sizeof u);
    lg("WEB OnFailedLoad error=%#x type=%d url=%s msg=%s", err, type, u, m);
    o_wvfail(self, err, msg, type, url);
}
/* static bool isPartOfPlaystationNet(string hostName) */
static int (*o_wvpsn)(void *);
static int h_wvpsn(void *host)
{
    char h[200]; mstr(host, h, sizeof h);
    int r = o_wvpsn(host) & 0xff;
    if (!r && our_host(h)) r = 1;
    if (atomic_fetch_add(&c_web, 1) < 200) lg("WEB isPartOfPlaystationNet(%s) -> %d", h, r);
    return r;
}
/* bool OnNavigationConfirm(string url, NavigationType type) */
static int (*o_wvnav)(void *, void *, int);
static int h_wvnav(void *self, void *url, int type)
{
    char u[400]; mstr(url, u, sizeof u);
    int r = o_wvnav(self, url, type) & 0xff;
    if (!r && strstr(u, "://example.com/")) r = 1;   /* our hosted psn web apps */
    lg("WEB NavigationConfirm type=%d %s -> %d", type, u, r);
    return r;
}
/* bool OnDecidePolicyForResponse(int httpStatusCode, string url, string mimeType) */
static int (*o_wvpol)(void *, int, void *, void *);
static int h_wvpol(void *self, int st, void *url, void *mime)
{
    char u[400], m[80]; mstr(url, u, sizeof u); mstr(mime, m, sizeof m);
    int r = o_wvpol(self, st, url, mime) & 0xff;
    if (atomic_fetch_add(&c_web, 1) < 200) lg("WEB Response %d %s (%s) -> %d", st, u, m, r);
    return r;
}


/* FriendPlugin switches - native profile not web, no sign in detour */
static int (*o_richen)(void);
static int h_richen(void)
{
    int real = o_richen() & 0xff;
    OrbisKernelStat st; int nat = sceKernelStat(UD "/GoldHEN/psnprobe.native", &st) == 0;
    if (atomic_fetch_add(&c_web, 1) < 200) lg("FRIEND RichProfileEnabled real=%d -> %d (%s profile)", real, nat ? 0 : 1, nat ? "native" : "web");
    return nat ? 0 : 1;
}
static int (*o_chksi)(void *, void *, void **);
static int h_chksi(void *self, void *uri, void **fallback)
{
    char u[300], f[300]; mstr(uri, u, sizeof u);
    int real = o_chksi(self, uri, fallback) & 0xff;
    mstr(fallback ? *fallback : NULL, f, sizeof f);
    lg("FRIEND CheckSigninState uri=%s real=%d fallback=%s -> 1", u, real, f);
    return 1;
}
static void *(*o_fcreate)(void *, void *, void *, void **);
static void *h_fcreate(void *self, void *uri, void *app, void **fallback)
{
    char u[300]; mstr(uri, u, sizeof u);
    void *r = o_fcreate(self, uri, app, fallback);
    char f[300]; mstr(fallback ? *fallback : NULL, f, sizeof f);
    lg("FRIEND CreateScene uri=%s -> scene=%p fallback=%s", u, r, f);
    return r;
}
static void *g_appImg;
static void find_img(void *asmb, void *u)
{
    (void)u;
    void *img = mono_assembly_get_image(asmb);
    if (img && !g_appImg && mono_class_from_name(img, "Sce.Vsh.ShellUI.Base", "SharedWebView")) g_appImg = img;
}
static int mhook(void *klass, const char *name, int argc, void *fn, void **orig)
{
    void *m = klass ? mono_class_get_method_from_name(klass, name, argc) : NULL;
    if (!m) { lg("mono %s/%d: method not found", name, argc); return 0; }
    void *code = mono_compile_method(m);
    if (!code) { lg("mono %s: no code", name); return 0; }
    const unsigned char *cb = (const unsigned char *)code;
    if (cb[0] == 0xff && cb[1] == 0x25 && (reg_init(), !reg_find(cb))) { lg("mono %s: already hooked, left as is", name); return 1; }
    return install(name, code, fn, orig);
}
/* Sce.Vsh.Friend.Util.IsSignedIn(int userId) - friend libs own check before every psn request */
static int (*o_fisi)(int);
static int h_fisi(int user)
{
    int real = o_fisi(user) & 0xff;
    int r = is_linked(user) ? 1 : real;
    if (atomic_fetch_add(&c_web, 1) < 200) lg("FRIEND Util.IsSignedIn(%#x) real=%d -> %d", user, real, r);
    return r;
}
/* ---- whats new / live area (Sce.Vsh.ShellUI.TopMenu.LiveAreaScene) - own web view + checks ---- */
static volatile int g_wnFocus;   /* 1 while whats new is focused */
static void (*o_lacctor)(void *, void *, int, void *, void *);
static void h_lacctor(void *self, void *tid, int maint, void *item, void *home) { g_wnFocus = 0; o_lacctor(self, tid, maint, item, home); }
static void (*o_lawn)(void *);
static void h_lawn(void *self) { g_wnFocus = 1; o_lawn(self); }
static int fg_linked2(void) { int u = -1; return sceUserServiceGetForegroundUser(&u) == 0 && is_linked(u); }
#define WN_APP "https://example.com/psn/whatsnew/unibeam/ps4/v1200.2.0+954/?diskCacheCleanUpGUID=96cd00bb23d0ec01"
static void (*o_laload)(void *, void *, void *);
static void h_laload(void *self, void *loc, void *app)
{
    char l[400], a[400]; mstr(loc, l, sizeof l); mstr(app, a, sizeof a);
    static char last[800]; char cur[800]; snprintf(cur, sizeof cur, "%s|%s", l, a);
    if (strcmp(cur, last)) { snprintf(last, sizeof last, "%s", cur); lg("LIVEAREA LoadLocation loc=%s app=%s wn=%d", l, a, g_wnFocus); }
    if (g_wnFocus && !l[0] && fg_linked2()) {   /* whats new focused but no location - give it ours */
        void *dom = mono_get_root_domain();
        void *nl = mono_string_new(dom, "psnsint:whatsnew"), *na = mono_string_new(dom, WN_APP);
        if (nl && na) { static int once; if (!once++) lg("LIVEAREA -> What's New set to PsnR (%s)", WN_APP); loc = nl; app = na; }
    }
    o_laload(self, loc, app);
}
static void (*o_lanav)(void *, void *, int, uint8_t *);
static void h_lanav(void *self, void *url, int type, uint8_t *res)
{
    char u[400]; mstr(url, u, sizeof u);
    o_lanav(self, url, type, res);
    int before = res ? *res : -1;
    if (res && !*res && strstr(u, "://example.com/")) *res = 1;   /* our hosted whats new */
    lg("LIVEAREA NavigationConfirm type=%d %s -> %d (was %d)", type, u, res ? *res : -1, before);
}
static void *(*o_laget)(void *);
static void *h_laget(void *self)
{
    void *r = o_laget(self); char u[400]; mstr(r, u, sizeof u);
    if (atomic_fetch_add(&c_web, 1) < 200) lg("LIVEAREA GetLocation -> %s", u);
    return r;
}
static void (*o_lamaint)(void *, void *);
static void h_lamaint(void *self, void *an) { lg("LIVEAREA OnNotifyMaintenance"); o_lamaint(self, an); }
static void (*o_lacreate)(void *);
static void h_lacreate(void *self) { lg("LIVEAREA CreateWebView"); o_lacreate(self); }
static void (*o_lahome)(void *);
static void h_lahome(void *self) { lg("LIVEAREA LoadAppHome"); o_lahome(self); }
/* LiveAreaConfig.IsSignIn() / IsConnectedActiveSignin() - whats new psn check (no user arg = foreground user) */
static int fg_linked(void) { int u = -1; return sceUserServiceGetForegroundUser(&u) == 0 && is_linked(u); }
static int (*o_lasi)(void);
static int h_lasi(void) { int real = o_lasi() & 0xff; int r = real || fg_linked(); if (atomic_fetch_add(&c_web, 1) < 200) lg("LIVEAREA IsSignIn real=%d -> %d", real, r); return r; }
static int (*o_laca)(void);
static int h_laca(void) { int real = o_laca() & 0xff; int r = real || fg_linked(); if (atomic_fetch_add(&c_web, 1) < 200) lg("LIVEAREA IsConnectedActiveSignin real=%d -> %d", real, r); return r; }
/* SharedStoreRoot (live area / whats new web view): .ctor(scene, string app, json, bool, ShellApp) + LoadLocation(loc, app, json) */
static void (*o_srctor)(void *, void *, void *, void *, int, void *);
static void h_srctor(void *self, void *scene, void *app, void *json, int b, void *sapp)
{
    char a[400]; mstr(app, a, sizeof a); lg("STOREROOT ctor app=%s flag=%d", a, b & 0xff);
    o_srctor(self, scene, app, json, b, sapp);
}
static void (*o_srload)(void *, void *, void *, void *);
static void h_srload(void *self, void *loc, void *app, void *json)
{
    char l[400], a[400]; mstr(loc, l, sizeof l); mstr(app, a, sizeof a);
    static char last[800]; char cur[800]; snprintf(cur, sizeof cur, "%s|%s", l, a);
    if (strcmp(cur, last)) { snprintf(last, sizeof last, "%s", cur); lg("STOREROOT LoadLocation loc=%s app=%s", l, a); }
    o_srload(self, loc, app, json);
}
static int (*o_laen)(void);
static int h_laen(void)
{
    int real = o_laen() & 0xff;
    if (atomic_fetch_add(&c_web, 1) < 200) lg("LIVEAREA IsEnableWebView real=%d -> 1", real);
    return 1;
}
/* ---- react native fetch (NetworkingModule.sendRequest): sony api hosts -> psnr /npapi ---- */
static int rn_rewrite(const char *u, char *out, size_t cap)
{
    const char *X = "https://example.com/npapi/";
    if (strncmp(u, "https://", 8)) return 0;
    const char *h = u + 8, *sl = strchr(h, '/'); if (!sl) sl = h + strlen(h);
    size_t hl = (size_t)(sl - h); char host[200]; if (hl >= sizeof host) return 0;
    memcpy(host, h, hl); host[hl] = 0;
    char lab[64]; const char *d = strchr(host, '.'); if (!d || (size_t)(d - host) >= sizeof lab) return 0;
    memcpy(lab, host, (size_t)(d - host)); lab[d - host] = 0;
    const char *e = host + hl;
    #define ENDS(sfx) (hl > strlen(sfx) && !strcmp(e - strlen(sfx), sfx))
    if (ENDS(".km.playstation.net") && strstr(host, ".api.")) return snprintf(out, cap, "%skm-%s%s", X, lab, sl) < (int)cap;
    if (ENDS(".community.playstation.net") && !strcmp(lab, "asm")) return snprintf(out, cap, "%sasm%s", X, !strncmp(sl, "/asm", 4) ? sl + 4 : sl) < (int)cap;
    if (ENDS(".api.playstation.com")) return snprintf(out, cap, "%s%s%s", X, lab, sl) < (int)cap;
    if (ENDS(".playstation.net") && (!strcmp(lab, "ps4") || !strcmp(lab, "ps5") || !strcmp(lab, "prospero")) && !strncmp(sl, "/api/", 5))
        return snprintf(out, cap, "%snp-%s%s", X, lab, sl + 4) < (int)cap;
    #undef ENDS
    return 0;
}
static void (*o_rnsend)(void *, void *, void *, int, void *, void *, void *, int, int);
static void h_rnsend(void *self, void *method, void *url, int rid, void *hdrs, void *data, void *rtype, int incr, int timeout)
{
    char u[1200], m[16], nu[1300]; mstr(url, u, sizeof u); mstr(method, m, sizeof m);
    int fu = -1; sceUserServiceGetForegroundUser(&fu);
    if (is_linked(fu) && rn_rewrite(u, nu, sizeof nu)) {
        void *ns = mono_string_new(mono_get_root_domain(), nu);
        if (ns) { if (atomic_fetch_add(&c_web, 1) < 400) lg("RN fetch %s %s -> %s", m, u, nu); url = ns; }
    } else if (atomic_fetch_add(&c_web, 1) < 400) lg("RN fetch %s %s (unchanged)", m, u);
    o_rnsend(self, method, url, rid, hdrs, data, rtype, incr, timeout);
}
/* react native js errors (ExceptionsManagerModule.reportSoft/FatalException(title, details, id)) -> our log */
static void (*o_rnsoft)(void *, void *, void *, int);
static void h_rnsoft(void *self, void *title, void *det, int id) { char t[600]; mstr(title, t, sizeof t); lg("RN JS soft error #%d: %s", id, t); o_rnsoft(self, title, det, id); }
static void (*o_rnfatal)(void *, void *, void *, int);
static void h_rnfatal(void *self, void *title, void *det, int id) { char t[600]; mstr(title, t, sizeof t); lg("RN JS FATAL error #%d: %s", id, t); o_rnfatal(self, title, det, id); }
static void *g_rnImg;
static void find_rnimg(void *asmb, void *u)
{
    (void)u; void *img = mono_assembly_get_image(asmb); const char *n = img ? mono_image_get_name(img) : NULL;
    if (n && !strcmp(n, "ReactNative.PUI")) g_rnImg = img;
}
/* ProfileCacheManager.RequestUpdate(userId, type, reg, regLocal) - cached profile never refreshes without a real
 * psn sign in so the dashboard keeps the old pic. first request per session for the linked user = Force (1) */
static void (*o_pcreq)(void *, int, int, void *, void *);
static void h_pcreq(void *self, int user, int type, void *reg, void *regl)
{
    static int forced;
    if (type == 0 && is_linked(user) && !forced) { forced = 1; type = 1; lg("PROFILECACHE RequestUpdate user=%#x -> forced refresh (PsnR avatar)", user); }
    o_pcreq(self, user, type, reg, regl);
}
/* ---- tell the ui psn sign in changed -> signed in (Sce.Vsh.Lx.UT.Np.Utility.OnNotifyState). same call
 * sonys native psn lib makes on a real sign in. home screen redraws avatar + name, no reset ---- */
extern void *mono_class_get_nested_types(void *, void **);
extern const char *mono_class_get_name(void *);
extern void *mono_runtime_invoke(void *, void *, void **, void **);
extern void *mono_array_new(void *, void *, uintptr_t);
extern void *mono_get_byte_class(void);
extern void *mono_object_to_string(void *, void **);
static void *nested(void *k, const char *name)
{
    void *it = NULL, *n;
    while (k && (n = mono_class_get_nested_types(k, &it))) if (!strcmp(mono_class_get_name(n), name)) return n;
    return NULL;
}
static void *g_lxImg;
static void find_lximg(void *asmb, void *u)
{
    (void)u; void *img = mono_assembly_get_image(asmb); const char *n = img ? mono_image_get_name(img) : NULL;
    if (n && !strcmp(n, "Sce.Vsh.Lx")) g_lxImg = img;
}
static void np_notify_signed_in(void)
{
    int user = -1;
    if (sceUserServiceGetForegroundUser(&user) != 0 || !is_linked(user)) { lg("NOTIFY skipped (foreground user not linked)"); return; }
    char name[17] = "PsnUser";
    int fd = sceKernelOpen(NAME_PATH, 0, 0);
    if (fd >= 0) {
        char b[64] = { 0 }; int n = sceKernelRead(fd, b, sizeof b - 1); sceKernelClose(fd); int j = 0;
        for (int i = 0; i < n && j < 16; i++) { char c = b[i]; if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') name[j++] = c; else if (j) break; }
        if (j >= 3) name[j] = 0;
    }
    mono_assembly_foreach(find_lximg, NULL);
    void *ut = g_lxImg ? mono_class_from_name(g_lxImg, "Sce.Vsh.Lx", "UT") : NULL;
    void *util = nested(nested(ut, "Np"), "Utility");
    void *m = util ? mono_class_get_method_from_name(util, "OnNotifyState", 4) : NULL;
    if (!m) { lg("NOTIFY: Sce.Vsh.Lx UT/Np/Utility.OnNotifyState not found (img=%p ut=%p util=%p)", g_lxImg, ut, util); return; }
    void *dom = mono_get_root_domain();
    /* managed SceNpId = { SceNpOnlineId handle { string data; byte[] dummy }, string opt, byte[] reserved } */
    void *npid[4];
    npid[0] = mono_string_new(dom, name);
    npid[1] = mono_array_new(dom, mono_get_byte_class(), 3);
    npid[2] = mono_string_new(dom, "");
    npid[3] = mono_array_new(dom, mono_get_byte_class(), 8);
    int state = 2;                 /* SIGNED_IN */
    intptr_t arg = 0;
    void *args[4] = { &user, &state, npid, &arg };
    void *exc = NULL;
    mono_runtime_invoke(m, NULL, args, &exc);
    char em[400] = "ok";
    if (exc) { void *ex2 = NULL; void *ms = mono_object_to_string(exc, &ex2); if (ms && !ex2) mstr(ms, em, sizeof em); else snprintf(em, sizeof em, "EXCEPTION (no text)"); }
    for (char *c = em; *c; c++) if (*c == '\n' || *c == '\r') *c = ' ';
    lg("NOTIFY OnNotifyState(user=%#x, SIGNED_IN, '%s') -> %s", user, name, em);
}
/* has to run on the ui (main) thread, listeners touch web views and real psn sends it there too.
 * LiveAreaScene.OnUpdate (per frame) runs it once, 12s after hooks are in */
static volatile int g_notifyDue, g_notifyDone;
static void *notify_main(void *a)
{
    (void)a;
    sceKernelUsleep(12 * 1000 * 1000);   /* npmanager hooks are in by now */
    g_notifyDue = 1;
    return NULL;
}
/* dev commands: /user/data/GoldHEN/psnr/cmd.txt (checked ~1/s on ui thread, deleted after):
 *   notify  = send signed in notice again     refresh = ProfileCacheManager.RefreshCache(user)
 *   pcver   = ProfileCacheManager.Instance.NotifyUpdateProfileCacheVersion(user) */
static void run_cmd(const char *c)
{
    int user = -1; sceUserServiceGetForegroundUser(&user);
    void *pc = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.ProfileCache", "ProfileCacheManager");
    void *exc = NULL, *args[1] = { &user };
    if (!strncmp(c, "notify", 6)) { np_notify_signed_in(); return; }
    if (!strncmp(c, "refresh", 7)) {
        void *m = pc ? mono_class_get_method_from_name(pc, "RefreshCache", 1) : NULL;
        if (m) mono_runtime_invoke(m, NULL, args, &exc);
        lg("CMD refresh -> %s", !m ? "no method" : exc ? "exception" : "ok"); return;
    }
    if (!strncmp(c, "pcver", 5)) {
        void *gi = pc ? mono_class_get_method_from_name(pc, "get_Instance", 0) : NULL;
        void *inst = gi ? mono_runtime_invoke(gi, NULL, NULL, &exc) : NULL;
        void *m = pc ? mono_class_get_method_from_name(pc, "NotifyUpdateProfileCacheVersion", 1) : NULL;
        if (inst && m) { exc = NULL; mono_runtime_invoke(m, inst, args, &exc); }
        lg("CMD pcver inst=%p -> %s", inst, !m ? "no method" : exc ? "exception" : "ok"); return;
    }
    lg("CMD unknown '%s'", c);
}
static void (*o_laupd)(void *);
static void h_laupd(void *self)
{
    o_laupd(self);
    static uint64_t nextCmd;
    uint64_t t = sceKernelGetProcessTime();
    if (t >= nextCmd) {
        nextCmd = t + 1000000;
        char c[64] = { 0 }; int fd = sceKernelOpen(UD "/GoldHEN/psnr/cmd.txt", 0, 0);
        if (fd >= 0) { int n = sceKernelRead(fd, c, sizeof c - 1); sceKernelClose(fd); sceKernelUnlink(UD "/GoldHEN/psnr/cmd.txt"); if (n > 0) { c[n] = 0; run_cmd(c); } }
    }
    if (g_notifyDue && !g_notifyDone) {
        g_notifyDone = 1; np_notify_signed_in();
        /* then make everything showing the avatar reload it (ProfileCacheManager.RefreshCache(userId)) */
        int user = -1; sceUserServiceGetForegroundUser(&user);
        void *pc = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.ProfileCache", "ProfileCacheManager");
        void *rm = pc ? mono_class_get_method_from_name(pc, "RefreshCache", 1) : NULL;
        if (rm && is_linked(user)) { void *args[1] = { &user }; void *exc = NULL; mono_runtime_invoke(rm, NULL, args, &exc); lg("NOTIFY RefreshCache(%#x) -> %s", user, exc ? "exception" : "ok"); }
    }
}
static void *g_friendLibImg;
static void find_friendlib(void *asmb, void *u)
{
    (void)u;
    void *img = mono_assembly_get_image(asmb);
    const char *n = img ? mono_image_get_name(img) : NULL;
    if (n && !strcmp(n, "Sce.Vsh.Friend")) g_friendLibImg = img;
}
static void *mono_main(void *arg)
{
    (void)arg;
    /* at dashboard start (keeper) mono + app assembly come up a bit after us, wait up to 120s */
    void *dom = NULL;
    for (int i = 0; i < 240 && !g_appImg; i++) {
        sceKernelUsleep(500 * 1000);
        if (!dom) { dom = mono_get_root_domain(); if (dom) mono_thread_attach(dom); }
        if (dom) mono_assembly_foreach(find_img, NULL);
    }
    if (!dom) { lg("mono: no root domain"); return NULL; }
    if (!g_appImg) { lg("mono: SharedWebView not found in any assembly"); return NULL; }
    lg("---- web hooks: SharedWebView in image '%s' ----", mono_image_get_name(g_appImg));
    void *k = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.Base", "SharedWebView");
    int ok = 0;
    ok += mhook(k, "OnFailedLoad", 4, (void *)h_wvfail, (void **)&o_wvfail);
    ok += mhook(k, "isPartOfPlaystationNet", 1, (void *)h_wvpsn, (void **)&o_wvpsn);
    ok += mhook(k, "OnNavigationConfirm", 2, (void *)h_wvnav, (void **)&o_wvnav);
    ok += mhook(k, "OnDecidePolicyForResponse", 3, (void *)h_wvpol, (void **)&o_wvpol);
    ok += mhook(k, "LoadLocation", 7, (void *)h_wvload, (void **)&o_wvload);
    void *fk = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.Friend", "FriendPlugin");
    if (!fk) lg("mono: FriendPlugin class not found");
    ok += mhook(fk, "get_RichProfileEnabled", 0, (void *)h_richen, (void **)&o_richen);
    ok += mhook(fk, "CheckSigninState", 2, (void *)h_chksi, (void **)&o_chksi);
    ok += mhook(fk, "CreateScene", 3, (void *)h_fcreate, (void **)&o_fcreate);
    mono_assembly_foreach(find_friendlib, NULL);
    void *uk = g_friendLibImg ? mono_class_from_name(g_friendLibImg, "Sce.Vsh.Friend", "Util") : NULL;
    if (!uk) lg("mono: Sce.Vsh.Friend.Util not found");
    ok += mhook(uk, "IsSignedIn", 1, (void *)h_fisi, (void **)&o_fisi);
    void *lk = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.TopMenu", "LiveAreaScene");
    void *lm = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.TopMenu", "LiveAreaManager");
    if (!lk || !lm) lg("mono: LiveAreaScene=%p LiveAreaManager=%p", lk, lm);
    ok += mhook(lk, "LoadLocation", 2, (void *)h_laload, (void **)&o_laload);
    ok += mhook(lk, "OnNavigationComfirm", 3, (void *)h_lanav, (void **)&o_lanav);
    ok += mhook(lk, "GetLocation", 0, (void *)h_laget, (void **)&o_laget);
    ok += mhook(lk, "OnNotifyMaintenance", 1, (void *)h_lamaint, (void **)&o_lamaint);
    ok += mhook(lk, "CreateWebView", 0, (void *)h_lacreate, (void **)&o_lacreate);
    ok += mhook(lk, "LoadAppHome", 0, (void *)h_lahome, (void **)&o_lahome);
    ok += mhook(lm, "IsEnableWebView", 0, (void *)h_laen, (void **)&o_laen);
    void *lc = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.TopMenu", "LiveAreaConfig");
    ok += mhook(lc, ".ctor", 4, (void *)h_lacctor, (void **)&o_lacctor);
    ok += mhook(lc, "InitWhatsNew", 0, (void *)h_lawn, (void **)&o_lawn);
    ok += mhook(lc, "IsSignIn", 0, (void *)h_lasi, (void **)&o_lasi);
    ok += mhook(lc, "IsConnectedActiveSignin", 0, (void *)h_laca, (void **)&o_laca);
    void *sr = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.Base", "SharedStoreRoot");
    ok += mhook(sr, ".ctor", 5, (void *)h_srctor, (void **)&o_srctor);
    ok += mhook(sr, "LoadLocation", 3, (void *)h_srload, (void **)&o_srload);
    mono_assembly_foreach(find_rnimg, NULL);
    void *nk = g_rnImg ? mono_class_from_name(g_rnImg, "ReactNative.Modules.Network", "NetworkingModule") : NULL;
    if (!nk) lg("mono: ReactNative NetworkingModule not found");
    ok += mhook(nk, "sendRequest", 8, (void *)h_rnsend, (void **)&o_rnsend);
    void *ek = g_rnImg ? mono_class_from_name(g_rnImg, "ReactNative.Modules.Core", "ExceptionsManagerModule") : NULL;
    ok += mhook(ek, "reportSoftException", 3, (void *)h_rnsoft, (void **)&o_rnsoft);
    ok += mhook(ek, "reportFatalException", 3, (void *)h_rnfatal, (void **)&o_rnfatal);
    void *pck = mono_class_from_name(g_appImg, "Sce.Vsh.ShellUI.ProfileCache", "ProfileCacheManager");
    ok += mhook(pck, "RequestUpdate", 4, (void *)h_pcreq, (void **)&o_pcreq);
    ok += mhook(lk, "OnUpdate", 0, (void *)h_laupd, (void **)&o_laupd);
    { OrbisPthread tn; scePthreadCreate(&tn, NULL, notify_main, NULL, "psnr_psnnotify"); }
    lg("web hooks installed: %d/27 - open your Profile now", ok);
    return NULL;
}
#endif

#ifdef TRACE_MODE
/* ---- tracer: every psn manager func the ui imports, logged with return code ---- */
#include "trace_funcs.h"
#define NTRACE ((int)(sizeof TRACE_FUNCS / sizeof TRACE_FUNCS[0]))
extern unsigned char xp_stub_pool[];
static atomic_int t_calls[192], t_neg[192];
static char t_aname[64][48];   /* names for raw address entries (idx >= NTRACE) */
static const char *tname(int i) { return i < NTRACE ? TRACE_FUNCS[i].name : t_aname[i - NTRACE]; }
__attribute__((used)) static void t_post(int idx, int rc, uint64_t a0)
{
    int c = atomic_fetch_add(&t_calls[idx], 1);
    if (rc < 0) { if (atomic_fetch_add(&t_neg[idx], 1) < 10) lg("T %s(%#llx) -> %#x", tname(idx), (unsigned long long)a0, rc); }
    else if (c < 3) lg("T %s(%#llx) -> %#x", tname(idx), (unsigned long long)a0, rc);
}
__attribute__((used)) static void t_pre(int idx, uint64_t a0)
{
    if (atomic_fetch_add(&t_calls[idx], 1) < 5) lg("T %s(%#llx) called (7+ args, no return logged)", tname(idx), (unsigned long long)a0);
}
/* build stub for idx, orig = its trampoline */
static int build_stub(unsigned char *b, int idx, uint64_t orig, int full)
{
    int o = 0;
    if (full) {
        o = emit_u8(b, o, 0x57);                                  /* push rdi (keep arg0)            rsp=0 mod 16 */
        o = emit_bytes(b, o, "\x48\xb8", 2); o = emit_imm64(b, o, orig);   /* mov rax, orig */
        o = emit_bytes(b, o, "\xff\xd0", 2);                       /* call rax */
        o = emit_u8(b, o, 0x59);                                  /* pop rcx (arg0)                  rsp=8 */
        o = emit_u8(b, o, 0x50); o = emit_u8(b, o, 0x52);         /* push rax; push rdx              rsp=8 */
        o = emit_bytes(b, o, "\x48\x83\xec\x08", 4);               /* sub rsp,8                       rsp=0 */
        o = emit_u8(b, o, 0xbf); o = emit_imm32(b, o, (uint32_t)idx);      /* mov edi, idx */
        o = emit_bytes(b, o, "\x89\xc6", 2);                       /* mov esi, eax */
        o = emit_bytes(b, o, "\x48\x89\xca", 3);                   /* mov rdx, rcx */
        o = emit_bytes(b, o, "\x48\xb8", 2); o = emit_imm64(b, o, (uint64_t)t_post);
        o = emit_bytes(b, o, "\xff\xd0", 2);
        o = emit_bytes(b, o, "\x48\x83\xc4\x08", 4);               /* add rsp,8 */
        o = emit_u8(b, o, 0x5a); o = emit_u8(b, o, 0x58);         /* pop rdx; pop rax */
        o = emit_u8(b, o, 0xc3);                                  /* ret */
    } else {
        o = emit_bytes(b, o, "\x57\x56\x52\x51\x41\x50\x41\x51", 8);   /* push rdi rsi rdx rcx r8 r9    rsp=8 */
        o = emit_bytes(b, o, "\x48\x83\xec\x08", 4);               /* sub rsp,8 */
        o = emit_bytes(b, o, "\x48\x89\xfe", 3);                   /* mov rsi, rdi */
        o = emit_u8(b, o, 0xbf); o = emit_imm32(b, o, (uint32_t)idx);
        o = emit_bytes(b, o, "\x48\xb8", 2); o = emit_imm64(b, o, (uint64_t)t_pre);
        o = emit_bytes(b, o, "\xff\xd0", 2);
        o = emit_bytes(b, o, "\x48\x83\xc4\x08", 4);
        o = emit_bytes(b, o, "\x41\x59\x41\x58\x59\x5a\x5e\x5f", 8);   /* pop r9 r8 rcx rdx rsi rdi */
        o = emit_bytes(b, o, "\xff\x25\x00\x00\x00\x00", 6); o = emit_imm64(b, o, orig);   /* jmp [rip] orig */
    }
    return o;
}
static void *trace_main(void *arg)
{
    (void)arg;
    sceKernelUsleep(2 * 1000 * 1000);
    lg("---- psn tracer start: %d functions ----", NTRACE);
    int hm = lib("libSceNpManager.sprx"), hc = lib("libSceNpCommon.sprx"), hw1 = lib("libSceNpWebApi.sprx"), hw2 = lib("libSceNpWebApi2.sprx");
    int hs[4] = { hm, hc, hw1, hw2 };
    int ok = 0;
    for (int i = 0; i < NTRACE && i < 128; i++) {
        void *t = sym(hs[TRACE_FUNCS[i].lib & 3], TRACE_FUNCS[i].name);
        if (!t) { lg("T %s: not found", TRACE_FUNCS[i].name); continue; }
        const unsigned char *tb = (const unsigned char *)t;
        uint64_t orig = (tb[0] == 0xff && tb[1] == 0x25) ? 0 : (uint64_t)(xp_tramp_pool + 128 * g_poolUsed);
        if (!orig) { uint64_t prev; memcpy(&prev, tb + 6, 8); orig = prev; }   /* chained - our stub then the existing hook */
        unsigned char stub[128]; memset(stub, 0xcc, sizeof stub);
        int n = build_stub(stub, i, orig, TRACE_FUNCS[i].argc <= 6);
        unsigned char *slot = xp_stub_pool + 128 * i;
        if (!kwrite(slot, stub, (uint64_t)n)) { lg("T %s: stub write failed", TRACE_FUNCS[i].name); continue; }
        void *dummy;
        if (install(TRACE_FUNCS[i].name, t, slot, &dummy)) ok++;
    }
    /* raw addresses (daemon internals): /data/GoldHEN/psnr/trace_addrs.txt = "base 0x.." then "0xOFF name" lines */
    {
        static char tb2[4096]; int fd = sceKernelOpen("/data/GoldHEN/psnr/trace_addrs.txt", 0, 0), n2 = 0;
        if (fd >= 0) { n2 = (int)sceKernelRead(fd, tb2, sizeof tb2 - 1); sceKernelClose(fd); }
        uint64_t base = 0; int na = 0, okA = 0;
        for (char *L = n2 > 0 ? (tb2[n2] = 0, tb2) : NULL; L && *L && na < 64; ) {
            char *nx = strchr(L, '\n'); if (nx) *nx++ = 0;
            if (!strncmp(L, "base ", 5)) base = strtoull(L + 5, NULL, 16);
            else if (base && L[0] == '0') {
                char nm[48] = "?"; uint64_t off = strtoull(L, NULL, 16); char *sp = strchr(L, ' '); if (sp) snprintf(nm, sizeof nm, "%.47s", sp + 1);
                for (char *c = nm; *c; c++) if (*c == '\r') *c = 0;
                int idx = NTRACE + na; snprintf(t_aname[na], sizeof t_aname[na], "%s@%llx", nm, (unsigned long long)off); na++;
                uint8_t *t = (uint8_t *)(base + off);
                uint64_t orig = (t[0] == 0xff && t[1] == 0x25) ? 0 : (uint64_t)(xp_tramp_pool + 128 * g_poolUsed);
                if (!orig) { memcpy(&orig, t + 6, 8); }
                unsigned char stub[128]; memset(stub, 0xcc, sizeof stub);
                int sl = build_stub(stub, idx, orig, 1);
                unsigned char *slot = xp_stub_pool + 128 * idx;
                void *dummy;
                if (kwrite(slot, stub, (uint64_t)sl) && install(t_aname[na - 1], t, slot, &dummy)) okA++;
            }
            L = nx;
        }
        if (na) lg("tracer raw addresses: %d/%d hooked (base %#llx)", okA, na, (unsigned long long)base);
    }
    lg("tracer installed: %d/%d - open your Profile now", ok, NTRACE);
    return NULL;
}
#endif

#if defined(MONO_MODE) && defined(TOPMENU_MODE)
/* ---- home screen layout test (5.05): hide the party icon on the top row ----
 * SystemAreaManager keeps the shown icons in IconDispList. OnFocusUpdated runs on the ui thread
 * (only touch sonys ui there) so do it from inside that, once */
extern void *mono_object_get_class(void *);
extern void *mono_class_get_parent(void *);
extern void *mono_object_unbox(void *);
extern void *mono_runtime_invoke(void *, void *, void **, void **);
static void *mcall(void *obj, const char *name, int argc, void **args)
{
    if (!obj) return NULL;
    void *m = NULL;
    for (void *k = mono_object_get_class(obj); k && !m; k = mono_class_get_parent(k)) m = mono_class_get_method_from_name(k, name, argc);
    if (!m) { lg("TOPMENU %s/%d: not found", name, argc); return NULL; }
    void *exc = NULL; void *r = mono_runtime_invoke(m, obj, args, &exc);
    if (exc) lg("TOPMENU %s: threw", name);
    return r;
}
extern void *mono_class_get_fields(void *, void **);
extern const char *mono_field_get_name(void *);
extern void  mono_field_get_value(void *, void *, void *);
extern const char *mono_class_get_name(void *);
extern void *mono_field_get_type(void *);
extern int   mono_type_is_reference(void *);
static int hide_party(void *mgr)
{
    static int dumped;
    if (!dumped) {   /* whats in the manager (object fields + their class) */
        dumped = 1;
        for (void *k = mono_object_get_class(mgr); k; k = mono_class_get_parent(k)) {
            void *it = NULL, *fld;
            while ((fld = mono_class_get_fields(k, &it))) {
                if (!mono_type_is_reference(mono_field_get_type(fld))) continue;
                void *val = NULL; mono_field_get_value(mgr, fld, &val);
                lg("TOPMENU field %s.%s = %s", mono_class_get_name(k), mono_field_get_name(fld), val ? mono_class_get_name(mono_object_get_class(val)) : "null");
            }
        }
    }
    static const char *names[] = { "party", "Party", "PARTY", "SystemAreaIconParty", "SystemAreaPluginParty", "NPXS20108", "Sce.Vsh.ShellUI.Party" };
    for (unsigned n = 0; n < sizeof names / sizeof names[0]; n++) {
        void *ms = mono_string_new(mono_get_root_domain(), names[n]); void *a[1] = { ms };
        void *ic = mcall(mgr, "GetIconBase", 1, a);
        void *pn = mcall(mgr, "GetIconPanel", 1, a);
        if (ic || pn) {
            lg("TOPMENU '%s' -> icon %s panel %s", names[n], ic ? mono_class_get_name(mono_object_get_class(ic)) : "-", pn ? mono_class_get_name(mono_object_get_class(pn)) : "-");
            void *panel = pn ? pn : (ic ? mcall(ic, "get_basePanel", 0, NULL) : NULL);
            unsigned char f = 0; void *a2[1] = { &f };
            if (panel) { mcall(panel, "set_Visible", 1, a2); lg("TOPMENU  -> '%s' hidden", names[n]); return 1; }
        }
    }
    lg("TOPMENU no party icon found by name yet");
    return 0;
}
static void (*o_tmout)(void *);
static int g_tmHidden;
static void h_tmout(void *self) { o_tmout(self); if (!g_tmHidden) g_tmHidden = hide_party(self); }
static void *g_tmMgrClass;
static void (*o_icfocus)(void *);
static void h_icfocus(void *self)   /* SystemAreaIconBase.OnIconFocusIn - ui thread, any top row icon */
{
    o_icfocus(self);
    if (g_tmHidden || !g_tmMgrClass) return;
    void *gi = mono_class_get_method_from_name(g_tmMgrClass, "get_Instance", 0);
    void *exc = NULL; void *mgr = gi ? mono_runtime_invoke(gi, NULL, NULL, &exc) : NULL;
    if (mgr) g_tmHidden = hide_party(mgr);
}
static void (*o_tmfocus)(void *, int, int);
static int g_tmDone;
static void h_tmfocus(void *self, int from, int to)
{
    o_tmfocus(self, from, to);
    if (!g_tmDone) { g_tmDone = 1; g_tmHidden = hide_party(self); }
}
static void *g_tmImg;
static void tm_find(void *asmb, void *u)
{
    (void)u; void *img = mono_assembly_get_image(asmb);
    if (img && !g_tmImg && mono_class_from_name(img, "Sce.Vsh.ShellUI.TopMenu", "SystemAreaManager")) g_tmImg = img;
}
static void *topmenu_main(void *a)
{
    (void)a; sceKernelUsleep(2 * 1000 * 1000);
    void *dom = mono_get_root_domain(); mono_thread_attach(dom);
    mono_assembly_foreach(tm_find, NULL);
    void *k = g_tmImg ? mono_class_from_name(g_tmImg, "Sce.Vsh.ShellUI.TopMenu", "SystemAreaManager") : NULL;
    lg("TOPMENU module up: SystemAreaManager %s", k ? "found" : "NOT found");
    g_tmMgrClass = k;
    void *ib = g_tmImg ? mono_class_from_name(g_tmImg, "Sce.Vsh.ShellUI.TopMenu", "SystemAreaIconBase") : NULL;
    if (ib) lg("TOPMENU hook SystemAreaIconBase.OnIconFocusIn -> %d (move focus along the top row to apply)", mhook(ib, "OnIconFocusIn", 0, (void *)h_icfocus, (void **)&o_icfocus));
    return NULL;
}
#endif
EXPORT int module_start(size_t argc, const void *argv)
{
    (void)argc; (void)argv;
    if (atomic_exchange(&g_started, 1)) return 0;
#ifdef TRACE_MODE
    { OrbisPthread tt; scePthreadCreate(&tt, NULL, trace_main, NULL, "psnr_psntrace"); return 0; }
#endif
#if defined(MONO_MODE) && defined(TOPMENU_MODE)
    { OrbisPthread tt; scePthreadCreate(&tt, NULL, topmenu_main, NULL, "psnr_topmenu"); return 0; }
#endif
#ifdef MONO_MODE
    load_linked_user();
    { OrbisPthread tm; scePthreadCreate(&tm, NULL, mono_main, NULL, "psnr_psnweb"); return 0; }
#endif
#ifdef MDIS_MODE
    { OrbisPthread td; scePthreadCreate(&td, NULL, mdis_main, NULL, "psnr_mdis"); return 0; }
#endif
#ifdef MTRACE_MODE
    { OrbisPthread tq; scePthreadCreate(&tq, NULL, mtrace_main, NULL, "psnr_mtrace"); return 0; }
#endif
#ifdef HTTP_MODE
    { OrbisPthread th; scePthreadCreate(&th, NULL, http_main, NULL, "psnr_psnhttp"); return 0; }
#endif
#ifdef CORE_MODE
    { OrbisPthread tc; scePthreadCreate(&tc, NULL, core_main, NULL, "psnr_psncore"); return 0; }
#endif
    if (exists(OFF_PATH)) return 0;
    g_fake = !exists(NOFAKE);
    load_linked_user();
    int fd = sceKernelOpen(NAME_PATH, 0, 0);
    if (fd >= 0) {
        char b[64] = { 0 }; int n = sceKernelRead(fd, b, sizeof b - 1); sceKernelClose(fd);
        int j = 0;
        for (int i = 0; i < n && j < 16; i++) { char c = b[i]; if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') g_name[j++] = c; else if (j) break; }
        if (j >= 3) g_name[j] = 0; else memcpy(g_name, "PsnUser", 9);
    }
    OrbisPthread t;
    scePthreadCreate(&t, NULL, probe_main, NULL, "psnr_psnprobe");
    return 0;
}
EXPORT int module_stop(size_t argc, const void *argv) { (void)argc; (void)argv; return 0; }
