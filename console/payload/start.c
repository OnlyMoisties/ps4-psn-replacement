/* starter payload for goldhen :9090. loads the prx (already copied over ftp) into
 * the target process. no libc, result goes to /data/GoldHEN/psnprobe_start.txt */
typedef unsigned long u64;

static long sc3(long n, long a, long b, long c)
{
    long r; unsigned char cf;
    __asm__ volatile("movq %%rcx, %%r10\n\tsyscall\n\tsetc %1" : "=a"(r), "=qm"(cf) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r10", "r11", "memory");
    return cf ? -r : r;
}
static void cpy(char *d, const char *s, int cap) { int i = 0; for (; s[i] && i < cap - 1; i++) d[i] = s[i]; for (; i < cap; i++) d[i] = 0; }
static int hexu(char *o, u64 v) { const char *h = "0123456789abcdef"; char t[16]; int n = 0; do { t[n++] = h[v & 15]; v >>= 4; } while (v); for (int i = 0; i < n; i++) o[i] = t[n - 1 - i]; return n; }

struct prx_load { char process_name[32]; char prx_path[100]; u64 res; } __attribute__((packed));

__attribute__((section(".text.start"))) int _start(void)
{
    struct prx_load req;
#if defined(PRX_PARTY) || defined(PRX_PARTYTRACE3) || defined(PRX_PARTYTRACE2) || defined(PRX_PARTYTRACE) || defined(PRX_PARTYPROBE) || defined(PRX_PARTYPROBE2) || defined(PRX_PARTYPROBE3) || defined(PRX_PARTYPROBE4) || defined(PRX_PARTYPROBE5) || defined(PRX_PARTYPROBE6) || defined(PRX_PARTYPROBE7) || defined(PRX_PARTYPROBE8) || defined(PRX_PARTYPROBE9) || defined(PRX_PARTYPROBE10) || defined(PRX_PARTYPROBE11) || defined(PRX_PARTYPROBE12) || defined(PRX_PARTYPROBE13) || defined(PRX_PARTYPROBE14) || defined(PRX_PARTYPROBE15) || defined(PRX_PARTYPROBE16) || defined(PRX_PARTYPROBE17) || defined(PRX_PARTYPROBE18) || defined(PRX_PARTYPROBE19) || defined(PRX_PARTYPROBE20) || defined(PRX_PARTYPROBE21) || defined(PRX_PARTYPROBE22) || defined(PRX_PARTYPROBE23) || defined(PRX_PARTYPROBE24) || defined(PRX_PARTYPROBE25) || defined(PRX_PARTYPROBE26) || defined(PRX_PARTYPROBE27) || defined(PRX_PARTYPROBE28) || defined(PRX_PARTYPROBE29) || defined(PRX_PARTYPROBE30) || defined(PRX_PARTYPROBE31) || defined(PRX_PARTYPROBE32) || defined(PRX_PARTYPROBE33) || defined(PRX_PARTYPROBE34) || defined(PRX_PARTYPROBE35) || defined(PRX_PARTYPROBE36) || defined(PRX_PARTYPROBE37) || defined(PRX_PARTYPROBE38) || defined(PRX_PARTYPROBE39) || defined(PRX_PARTYPROBE40) || defined(PRX_PARTYPROBE41) || defined(PRX_PARTYKILL)
    cpy(req.process_name, "ScePartyDaemon", 32);
#elif defined(PRX_SCAN_CORE) || defined(PRX_CORE) || defined(PRX_KEEPER)
    cpy(req.process_name, "SceShellCore", 32);
#else
    cpy(req.process_name, "SceShellUI", 32);
#endif
#if defined(PRX_RESTART)
#define PRX_PATH "/Temp/psnr/shellrestart.prx"
#elif defined(PRX_TM505)
#define PRX_PATH "/user/data/GoldHEN/topmenu3.prx"
#elif defined(PRX_LX505)
#define PRX_PATH "/system_tmp/psnr/lxdump.prx"
#elif defined(PRX_PROBE5)
#define PRX_PATH "/Temp/psnr/psnprobe5.prx"
#elif defined(PRX_PROBE4)
#define PRX_PATH "/Temp/psnr/psnprobe4.prx"
#elif defined(PRX_PROBE3)
#define PRX_PATH "/Temp/psnr/psnprobe3.prx"
#elif defined(PRX_PROBE2)
#define PRX_PATH "/Temp/psnr/psnprobe2.prx"
#elif defined(PRX_WEB4)
#define PRX_PATH "/Temp/psnr/psnweb4.prx"
#elif defined(PRX_WEB3)
#define PRX_PATH "/Temp/psnr/psnweb3.prx"
#elif defined(PRX_WEB2)
#define PRX_PATH "/Temp/psnr/psnweb2.prx"
#elif defined(PRX_MDIS2)
#define PRX_PATH "/Temp/psnr/mdis2.prx"
#elif defined(PRX_MDIS)
#define PRX_PATH "/Temp/psnr/mdis.prx"
#elif defined(PRX_MTLIST2)
#define PRX_PATH "/Temp/psnr/mtlist2.prx"
#elif defined(PRX_MTLIST)
#define PRX_PATH "/Temp/psnr/mtlist.prx"
#elif defined(PRX_MTRACE3)
#define PRX_PATH "/Temp/psnr/mtrace3.prx"
#elif defined(PRX_MTRACE2)
#define PRX_PATH "/Temp/psnr/mtrace2.prx"
#elif defined(PRX_MTRACE)
#define PRX_PATH "/Temp/psnr/mtrace.prx"
#elif defined(PRX_HTTP)
#define PRX_PATH "/Temp/psnr/psnhttp.prx"
#elif defined(PRX_JS)
#define PRX_PATH "/Temp/psnr/jsdump.prx"
#elif defined(PRX_PARTYKILL)
#define PRX_PATH "/data/GoldHEN/partykill.prx"
#elif defined(PRX_PARTYPROBE41)
#define PRX_PATH "/data/GoldHEN/psndaemon41.prx"
#elif defined(PRX_PARTYPROBE40)
#define PRX_PATH "/data/GoldHEN/psndaemon40.prx"
#elif defined(PRX_PARTYPROBE39)
#define PRX_PATH "/data/GoldHEN/psndaemon39.prx"
#elif defined(PRX_PARTYPROBE38)
#define PRX_PATH "/data/GoldHEN/psndaemon38.prx"
#elif defined(PRX_PARTYPROBE37)
#define PRX_PATH "/data/GoldHEN/psndaemon37.prx"
#elif defined(PRX_PARTYPROBE36)
#define PRX_PATH "/data/GoldHEN/psndaemon36.prx"
#elif defined(PRX_PARTYPROBE35)
#define PRX_PATH "/data/GoldHEN/psndaemon35.prx"
#elif defined(PRX_PARTYPROBE34)
#define PRX_PATH "/data/GoldHEN/psndaemon34.prx"
#elif defined(PRX_PARTYPROBE33)
#define PRX_PATH "/data/GoldHEN/psndaemon33.prx"
#elif defined(PRX_PARTYPROBE32)
#define PRX_PATH "/data/GoldHEN/psndaemon32.prx"
#elif defined(PRX_PARTYPROBE31)
#define PRX_PATH "/data/GoldHEN/psndaemon31.prx"
#elif defined(PRX_PARTYPROBE30)
#define PRX_PATH "/data/GoldHEN/psndaemon30.prx"
#elif defined(PRX_PARTYPROBE29)
#define PRX_PATH "/data/GoldHEN/psndaemon29.prx"
#elif defined(PRX_PARTYPROBE28)
#define PRX_PATH "/data/GoldHEN/psndaemon28.prx"
#elif defined(PRX_PARTYPROBE27)
#define PRX_PATH "/data/GoldHEN/psndaemon27.prx"
#elif defined(PRX_PARTYPROBE26)
#define PRX_PATH "/data/GoldHEN/psndaemon26.prx"
#elif defined(PRX_PARTYPROBE25)
#define PRX_PATH "/data/GoldHEN/psndaemon25.prx"
#elif defined(PRX_PARTYPROBE24)
#define PRX_PATH "/data/GoldHEN/psndaemon24.prx"
#elif defined(PRX_PARTYPROBE23)
#define PRX_PATH "/data/GoldHEN/psndaemon23.prx"
#elif defined(PRX_PARTYPROBE22)
#define PRX_PATH "/data/GoldHEN/psndaemon22.prx"
#elif defined(PRX_PARTYPROBE21)
#define PRX_PATH "/data/GoldHEN/psndaemon21.prx"
#elif defined(PRX_PARTYPROBE20)
#define PRX_PATH "/data/GoldHEN/psndaemon20.prx"
#elif defined(PRX_PARTYPROBE19)
#define PRX_PATH "/data/GoldHEN/psndaemon19.prx"
#elif defined(PRX_PARTYPROBE18)
#define PRX_PATH "/data/GoldHEN/psndaemon18.prx"
#elif defined(PRX_PARTYPROBE17)
#define PRX_PATH "/data/GoldHEN/psndaemon17.prx"
#elif defined(PRX_PARTYPROBE16)
#define PRX_PATH "/data/GoldHEN/psndaemon16.prx"
#elif defined(PRX_PARTYPROBE15)
#define PRX_PATH "/data/GoldHEN/psndaemon15.prx"
#elif defined(PRX_PARTYPROBE14)
#define PRX_PATH "/data/GoldHEN/psndaemon14.prx"
#elif defined(PRX_PARTYPROBE13)
#define PRX_PATH "/data/GoldHEN/psndaemon13.prx"
#elif defined(PRX_PARTYPROBE12)
#define PRX_PATH "/data/GoldHEN/psndaemon12.prx"
#elif defined(PRX_PARTYPROBE11)
#define PRX_PATH "/data/GoldHEN/psndaemon11.prx"
#elif defined(PRX_PARTYPROBE10)
#define PRX_PATH "/data/GoldHEN/psndaemon10.prx"
#elif defined(PRX_PARTYPROBE9)
#define PRX_PATH "/data/GoldHEN/psndaemon9.prx"
#elif defined(PRX_PARTYPROBE8)
#define PRX_PATH "/data/GoldHEN/psndaemon8.prx"
#elif defined(PRX_PARTYPROBE7)
#define PRX_PATH "/data/GoldHEN/psndaemon7.prx"
#elif defined(PRX_PARTYPROBE6)
#define PRX_PATH "/data/GoldHEN/psndaemon6.prx"
#elif defined(PRX_PARTYPROBE5)
#define PRX_PATH "/data/GoldHEN/psndaemon5.prx"
#elif defined(PRX_PARTYPROBE4)
#define PRX_PATH "/data/GoldHEN/psndaemon4.prx"
#elif defined(PRX_PARTYPROBE3)
#define PRX_PATH "/data/GoldHEN/psndaemon3.prx"
#elif defined(PRX_PARTYPROBE2)
#define PRX_PATH "/data/GoldHEN/psndaemon2.prx"
#elif defined(PRX_PARTYPROBE)
#define PRX_PATH "/data/GoldHEN/psndaemon.prx"
#elif defined(PRX_PARTYTRACE3)
#define PRX_PATH "/data/GoldHEN/psntracec3.prx"
#elif defined(PRX_PARTYTRACE2)
#define PRX_PATH "/data/GoldHEN/psntracec2.prx"
#elif defined(PRX_PARTYTRACE)
#define PRX_PATH "/data/GoldHEN/psntracec.prx"
#elif defined(PRX_PARTY)
#define PRX_PATH "/data/GoldHEN/psncore.prx"
#elif defined(PRX_KEEPER)
#define PRX_PATH "/data/GoldHEN/psnkeeper.prx"
#elif defined(PRX_CORE)
#define PRX_PATH "/data/GoldHEN/psncore.prx"
#elif defined(PRX_WEB)
#define PRX_PATH "/Temp/psnr/psnweb.prx"
#elif defined(PRX_TRACE)
#define PRX_PATH "/Temp/psnr/psntrace.prx"
#elif defined(PRX_SCAN_CORE)
#define PRX_PATH "/data/GoldHEN/memscan_core.prx"
#elif defined(PRX_SCAN3)
#define PRX_PATH "/Temp/psnr/memscan4.prx"
#elif defined(PRX_SCAN2)
#define PRX_PATH "/Temp/psnr/memscan3.prx"
#elif defined(PRX_SCAN)
#define PRX_PATH "/Temp/psnr/memscan2.prx"
#else
#define PRX_PATH "/Temp/psnr/psnprobe.prx"
#endif
    cpy(req.prx_path, PRX_PATH, 100);
    req.res = ~0UL;
    long rc = sc3(500, 6, (long)&req, 0);
    char line[96]; int n = 0;
    const char *a = "rc=0x"; while (*a) line[n++] = *a++;
    n += hexu(line + n, (u64)rc);
    const char *b = " res=0x"; while (*b) line[n++] = *b++;
    n += hexu(line + n, req.res);
    line[n++] = '\n';
    long fd = sc3(5, (long)"/data/GoldHEN/psnprobe_start.txt", 0x601, 0666);
    if (fd >= 0) { sc3(4, fd, (long)line, n); sc3(6, fd, 0, 0); }
    return 0;
}
