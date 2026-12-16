// mono reflection dump for shellui - every class with Np / NpState / SignIn in the name or namespace
// + events and methods with signatures. used to find how the home screen hears about psn sign in changes
// writes /user/data/GoldHEN/lxdump.txt, read only
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <orbis/libkernel.h>

extern void *mono_get_root_domain(void);
extern void *mono_thread_attach(void *);
extern void  mono_assembly_foreach(void (*fn)(void *, void *), void *user);
extern void *mono_assembly_get_image(void *);
extern const char *mono_image_get_name(void *);
extern int   mono_image_get_table_rows(void *, int);
extern void *mono_class_get(void *, uint32_t);
extern const char *mono_class_get_name(void *);
extern const char *mono_class_get_namespace(void *);
extern void *mono_class_get_nesting_type(void *);
extern void *mono_class_get_methods(void *, void **);
extern void *mono_class_get_events(void *, void **);
extern const char *mono_event_get_name(void *);
extern const char *mono_method_get_name(void *);
extern void *mono_method_signature(void *);
extern char *mono_signature_get_desc(void *, int);
extern void  mono_free(void *);

static int g_fd = -1;
static void out(const char *fmt, ...)
{
    char b[700]; __builtin_va_list ap; __builtin_va_start(ap, fmt); int n = vsnprintf(b, sizeof b, fmt, ap); __builtin_va_end(ap);
    if (g_fd >= 0 && n > 0) sceKernelWrite(g_fd, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}
static char g_filt[8][48]; static int g_nfilt = -1;
static void load_filter(void)
{
    g_nfilt = 0;
    int fd = sceKernelOpen("/user/data/GoldHEN/lxdump_filter.txt", 0, 0);   /* optional filter, one class name bit per line */
    if (fd < 0) return;
    char b[512]; int n = (int)sceKernelRead(fd, b, sizeof b - 1); sceKernelClose(fd); if (n <= 0) return; b[n] = 0;
    for (char *l = b; *l && g_nfilt < 8;) { char *e = l; while (*e && *e != '\n' && *e != '\r') e++; int k = (int)(e - l);
        if (k > 0 && k < 48) { memcpy(g_filt[g_nfilt], l, (size_t)k); g_filt[g_nfilt][k] = 0; g_nfilt++; } l = *e ? e + 1 : e; }
}
static int hit(const char *s)
{
    if (g_nfilt < 0) load_filter();
    if (g_nfilt > 0) { for (int i = 0; s && i < g_nfilt; i++) if (strstr(s, g_filt[i])) return 1; return 0; }
    return s && (strstr(s, "NpState") || strstr(s, "SignIn") || strstr(s, "Signin") || !strcmp(s, "Np") || strstr(s, "NpManager") || strstr(s, "OnlineState"));
}
static void dump_img(void *asmb, void *u)
{
    (void)u;
    void *img = mono_assembly_get_image(asmb);
    const char *iname = img ? mono_image_get_name(img) : NULL;
    if (!img) return;
    int rows = mono_image_get_table_rows(img, 2);
    for (int r = 1; r <= rows; r++) {
        void *k = mono_class_get(img, 0x02000000u | (uint32_t)r);
        if (!k) continue;
        const char *cn = mono_class_get_name(k), *ns = mono_class_get_namespace(k);
        void *outer = mono_class_get_nesting_type(k);
        const char *on = outer ? mono_class_get_name(outer) : "";
        int want = hit(cn) || (outer && hit(on));
        void *it = NULL, *m;
        if (!want) {   /* plus anything with an event/method like NpStateChanged */
            while ((m = mono_class_get_events(k, &it))) if (hit(mono_event_get_name(m))) { want = 1; break; }
        }
        if (!want) continue;
        out("== [%s] %s.%s%s%s\n", iname ? iname : "?", ns ? ns : "", outer ? on : "", outer ? "/" : "", cn);
        it = NULL;
        while ((m = mono_class_get_events(k, &it))) out("   event %s\n", mono_event_get_name(m));
        it = NULL;
        while ((m = mono_class_get_methods(k, &it))) {
            void *sig = mono_method_signature(m);
            char *d = sig ? mono_signature_get_desc(sig, 1) : NULL;
            out("   %s(%s)\n", mono_method_get_name(m), d ? d : "");
            if (d) mono_free(d);
        }
    }
}
static void *dump_main(void *a)
{
    (void)a;
    sceKernelUsleep(1000 * 1000);
    void *dom = mono_get_root_domain(); if (!dom) return NULL;
    mono_thread_attach(dom);
    g_fd = sceKernelOpen("/user/data/GoldHEN/lxdump.txt", 0x601, 0666);
    mono_assembly_foreach(dump_img, NULL);
    out("-- done\n");
    if (g_fd >= 0) sceKernelClose(g_fd);
    return NULL;
}
__attribute__((visibility("default"))) int module_start(size_t argc, const void *argv)
{
    (void)argc; (void)argv;
    OrbisPthread t; scePthreadCreate(&t, NULL, dump_main, NULL, "psnr_lxdump");
    return 0;
}
__attribute__((visibility("default"))) int module_stop(size_t argc, const void *argv) { (void)argc; (void)argv; return 0; }
