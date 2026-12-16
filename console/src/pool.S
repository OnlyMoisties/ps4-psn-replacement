/* Trampoline pool: 24 slots x 128 bytes inside our own .text, filled by GoldHEN process-write at hook time. */
.text
.p2align 6
.globl xp_tramp_pool
.hidden xp_tramp_pool
#ifndef POOL_SLOTS
#define POOL_SLOTS 64
#endif
xp_tramp_pool:
    .fill POOL_SLOTS*128, 1, 0xcc
#ifdef TRACE_MODE
.globl xp_stub_pool
.hidden xp_stub_pool
.p2align 6
xp_stub_pool:
    .fill POOL_SLOTS*256, 1, 0xcc
#endif
