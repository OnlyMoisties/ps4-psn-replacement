// shell restart - loads into shellui, waits 1s so the goldhen load call returns, then
// exits shellui. system starts a fresh one = every probe copy gone
#include <stddef.h>
#include <stdint.h>
#include <orbis/libkernel.h>

long orbis_syscall(long num, ...);
static void *bye(void *a)
{
    (void)a;
    sceKernelUsleep(1000 * 1000);
    orbis_syscall(1, 0);              /* exit(0) not SIGKILL, SIGKILL gives CE-36329-3 */
    return 0;
}
__attribute__((visibility("default"))) int module_start(size_t argc, const void *argv)
{
    (void)argc; (void)argv;
    OrbisPthread t;
    scePthreadCreate(&t, NULL, bye, NULL, "psnr_shellrestart");
    return 0;
}
__attribute__((visibility("default"))) int module_stop(size_t argc, const void *argv) { (void)argc; (void)argv; return 0; }
