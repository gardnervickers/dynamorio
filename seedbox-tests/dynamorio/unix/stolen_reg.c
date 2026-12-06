/* Application uses of the register DynamoRIO steals on AArch64 (SRN, 28 or 23;
 * run with -steal_reg SRN). Written for the fork; no DR internal API or layout
 * is used. Each check prints ok or FAIL; the exit status is the number of
 * failures. Covers every shape the stolen-register mangling distinguishes
 * (loads and stores based on the register, loads into and stores of it, moves,
 * arithmetic, branches on and through it, atomics, exclusives, pointer
 * authentication), faults whose handler checks the frame and rewrites it,
 * asynchronous signals and code flushes while a loop names the register, a
 * raw fork, and threads. No timing: the signal sender waits for each handler.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SRN
#define SRN 28
#endif
#define STR_(x) #x
#define STR(x) STR_(x)
#define SR "x" STR(SRN)
#define WSR "w" STR(SRN)

static int failures;
static void check(const char *what, int ok)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok)
        failures++;
}

static uint64_t table[16] = { 0x1111111111111111, 0x2222222222222222, 0x3333333333333333,
                              0x4444444444444444, 0x5555555555555555, 0x6666666666666666,
                              0x7777777777777777, 0x88888888f8888888 };
static uint64_t scratch_memory[16];

/* Runs `body` with SR = a, x1 = b, x2 = c; returns x0, and SR in *sr_out. */
#define RUN(body, a, b, c, sr_out)                                                        \
    __extension__({                                                                        \
        register uint64_t r0 __asm__("x0") = 0;                                            \
        register uint64_t r1 __asm__("x1") = (uint64_t)(b);                                \
        register uint64_t r2 __asm__("x2") = (uint64_t)(c);                                \
        register uint64_t r3 __asm__("x3") = (uint64_t)(a);                                \
        register uint64_t r4 __asm__("x4") = 0;                                            \
        __asm__ volatile("mov " SR ", x3\n" body "\n mov x4, " SR "\n"                     \
                         : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4)                \
                         :                                                                 \
                         : SR, "x5", "x6", "x7", "x9", "x10", "x16", "x17", "x18", "cc",     \
                           "memory",                                                       \
                           "v0", "v1");                                                    \
        *(sr_out) = r4;                                                                    \
        r0;                                                                                \
    })

static void shapes(void)
{
    uint64_t sr, r;
    uint64_t t = (uint64_t)table, m_ = (uint64_t)scratch_memory;
    /* Loads based on the register. */
    r = RUN("ldr x0, [" SR ", #8]", t, 0, 0, &sr);
    check("ldr x0,[SR,#8]", r == table[1] && sr == t);
    r = RUN("ldrb w0, [" SR ", #3]", t, 0, 0, &sr);
    check("ldrb w0,[SR,#3]", r == 0x11 && sr == t);
    r = RUN("ldrsw x0, [" SR ", #56]", t, 0, 0, &sr);
    check("ldrsw x0,[SR,#56]", r == 0xfffffffff8888888ull && sr == t);
    r = RUN("ldp x0, x5, [" SR ", #16]\n add x0, x0, x5", t, 0, 0, &sr);
    check("ldp x0,x5,[SR,#16]", r == table[2] + table[3] && sr == t);
    r = RUN("ldr x0, [" SR ", x1, lsl #3]", t, 4, 0, &sr);
    check("ldr x0,[SR,x1,lsl #3]", r == table[4] && sr == t);
    r = RUN("mov x0, #5\n ldr x0, [" SR ", x0, lsl #3]", t, 0, 0, &sr);
    check("ldr x0,[SR,x0,lsl #3]", r == table[5] && sr == t);
    r = RUN("ldr x0, [x1, " SR ", lsl #3]", 6, t, 0, &sr);
    check("ldr x0,[x1,SR,lsl #3]", r == table[6] && sr == 6);
    r = RUN("ldr q0, [" SR "]\n fmov x0, d0", t, 0, 0, &sr);
    check("ldr q0,[SR]", r == table[0] && sr == t);
    r = RUN("ldur x0, [" SR ", #1]", t, 0, 0, &sr);
    check("ldur x0,[SR,#1]", r == ((table[0] >> 8) | (table[1] << 56)) && sr == t);
    r = RUN("mov x18, #7\n ldr x18, [" SR ", #8]\n mov x0, x18", t, 0, 0, &sr);
    check("ldr x18,[SR,#8]", r == table[1] && sr == t);
    r = RUN("mov x18, x1\n add x0, x18, " SR "\n str " SR ", [x18]\n ldr x5, [x18]\n sub x0, x0, x5", 0x40, m_,
            0, &sr);
    check("x18 and SR in one instruction", r == m_ && sr == 0x40);
    /* Loads with writeback, and loads into the register. */
    r = RUN("ldr x0, [" SR "], #8", t, 0, 0, &sr);
    check("ldr x0,[SR],#8", r == table[0] && sr == t + 8);
    r = RUN("ldr x0, [" SR ", #8]!", t, 0, 0, &sr);
    check("ldr x0,[SR,#8]!", r == table[1] && sr == t + 8);
    r = RUN("ldr " SR ", [" SR ", #16]", t, 0, 0, &sr);
    check("ldr SR,[SR,#16]", sr == table[2]);
    r = RUN("ldr " SR ", [x1, #24]", 7, t, 0, &sr);
    check("ldr SR,[x1,#24]", sr == table[3]);
    r = RUN("ldr " WSR ", [x1, #24]", ~0ull, t, 0, &sr);
    check("ldr wSR,[x1,#24]", sr == (uint32_t)table[3]);
    r = RUN("ldp x0, " SR ", [x1]", 7, t, 0, &sr);
    check("ldp x0,SR,[x1]", r == table[0] && sr == table[1]);
    r = RUN("ldp " SR ", x0, [x1]", 7, t, 0, &sr);
    check("ldp SR,x0,[x1]", r == table[1] && sr == table[0]);
    /* Stores of the register and stores based on it. */
    uint64_t m = (uint64_t)scratch_memory;
    memset(scratch_memory, 0, sizeof(scratch_memory));
    r = RUN("str " SR ", [x1]\n stp x2, " SR ", [x1, #8]\n stp " SR ", x2, [x1, #24]", 0xabcdef, m,
            0x77, &sr);
    check("str/stp of SR", scratch_memory[0] == 0xabcdef && scratch_memory[1] == 0x77 &&
                               scratch_memory[2] == 0xabcdef && scratch_memory[3] == 0xabcdef &&
                               scratch_memory[4] == 0x77 && sr == 0xabcdef);
    memset(scratch_memory, 0, sizeof(scratch_memory));
    r = RUN("str x1, [" SR "]\n str w2, [" SR ", #12]\n stp x1, x2, [" SR ", #16]\n str x1, [" SR
            ", #32]!\n str x2, [" SR "], #8",
            m, 0x1234, 0x99, &sr);
    check("stores based on SR", scratch_memory[0] == 0x1234 &&
                                    scratch_memory[1] == 0x9900000000ull &&
                                    scratch_memory[2] == 0x1234 && scratch_memory[3] == 0x99 &&
                                    scratch_memory[4] == 0x99 && sr == m + 40);
    r = RUN("str " SR ", [" SR "]", m, 0, 0, &sr);
    check("str SR,[SR]", scratch_memory[0] == m && sr == m);
    /* Moves. */
    r = RUN("mov x0, " SR, 0x5a5a5a5a5a5a5a5a, 0, 0, &sr);
    check("mov x0,SR", r == 0x5a5a5a5a5a5a5a5a && sr == 0x5a5a5a5a5a5a5a5a);
    r = RUN("mov " SR ", x1", 1, 0xa5a5a5a5a5a5a5a5, 0, &sr);
    check("mov SR,x1", sr == 0xa5a5a5a5a5a5a5a5);
    r = RUN("mov w0, " WSR, 0x5a5a5a5a12345678, 0, 0, &sr);
    check("mov w0,wSR", r == 0x12345678 && sr == 0x5a5a5a5a12345678);
    r = RUN("mov " WSR ", w1", ~0ull, 0xa5a5a5a587654321, 0, &sr);
    check("mov wSR,w1", sr == 0x87654321);
    r = RUN("mov " SR ", xzr", 9, 0, 0, &sr);
    check("mov SR,xzr", sr == 0);
    r = RUN("mov " SR ", " SR, 0x31337, 0, 0, &sr);
    check("mov SR,SR", sr == 0x31337);
    r = RUN("mov " SR ", sp\n mov x0, sp\n sub x0, x0, " SR, 9, 0, 0, &sr);
    check("mov SR,sp", r == 0);
    /* Arithmetic and flags. */
    r = RUN("add " SR ", " SR ", #1\n add x0, " SR ", x1\n madd x0, x0, " SR ", x2", 10, 5, 3, &sr);
    check("add/madd", r == 16 * 11 + 3 && sr == 11);
    r = RUN("cmp " SR ", x1\n cset w0, lo\n csel " SR ", x1, x2, lo", 3, 4, 9, &sr);
    check("cmp/csel", r == 1 && sr == 4);
    r = RUN("adds " SR ", " SR ", x1\n cset w0, cs", ~0ull, 2, 0, &sr);
    check("adds SR", r == 1 && sr == 1);
    r = RUN("movz " SR ", #0x1234, lsl #16\n movk " SR ", #0x5678", 0, 0, 0, &sr);
    check("movz/movk SR", sr == 0x12345678);
    r = RUN("adr " SR ", 1f\n adr x0, 1f\n1: sub x0, x0, " SR, 5, 0, 0, &sr);
    check("adr SR", r == 0);
    r = RUN("mrs " SR ", tpidr_el0\n mrs x0, tpidr_el0\n sub x0, x0, " SR, 5, 0, 0, &sr);
    check("mrs SR,tpidr_el0", r == 0 && sr != 5);
    r = RUN("ubfx x0, " SR ", #8, #8\n bfi " SR ", x1, #0, #4", 0xab00, 0xf, 0, &sr);
    check("ubfx/bfi", r == 0xab && sr == 0xab0f);
    /* Branches on and through the register. */
    r = RUN("cbz " SR ", 1f\n mov x0, #2\n b 2f\n1: mov x0, #1\n2:", 0, 0, 0, &sr);
    check("cbz SR", r == 1 && sr == 0);
    r = RUN("cbnz " WSR ", 1f\n mov x0, #2\n b 2f\n1: mov x0, #1\n2:", 0x100000000ull, 0, 0, &sr);
    check("cbnz wSR", r == 2);
    r = RUN("tbnz " SR ", #40, 1f\n mov x0, #2\n b 2f\n1: mov x0, #1\n2:", 1ull << 40, 0, 0, &sr);
    check("tbnz SR", r == 1);
    r = RUN("adr " SR ", 1f\n br " SR "\n mov x0, #2\n1: add x0, x0, #1", 0, 0, 0, &sr);
    check("br SR", r == 1);
    r = RUN("mov x9, x30\n adr " SR ", 1f\n blr " SR "\n b 2f\n1: mov x0, #7\n ret\n2: mov x30, x9", 0,
            0, 0, &sr);
    check("blr SR", r == 7);
    /* Cache maintenance through the register. */
    r = RUN("dc cvau, " SR "\n dsb ish\n ic ivau, " SR "\n dsb ish\n isb\n"
            " ldr w0, [" SR "]",
            shapes, 0, 0, &sr);
    check("dc cvau/ic ivau SR", r == *(uint32_t *)shapes && sr == (uint64_t)shapes);
    /* Atomics and exclusives based on the register. */
    scratch_memory[0] = 40;
    r = RUN(".arch_extension lse\n ldadd x1, x0, [" SR "]", m, 2, 0, &sr);
    check("ldadd [SR]", r == 40 && scratch_memory[0] == 42 && sr == m);
    r = RUN("1: ldxr x0, [" SR "]\n add x5, x0, #1\n stxr w6, x5, [" SR "]\n cbnz w6, 1b", m, 0, 0,
            &sr);
    check("ldxr/stxr [SR]", r == 42 && scratch_memory[0] == 43 && sr == m);
    r = RUN("1: ldxr " SR ", [x1]\n add x5, " SR ", #1\n stxr w6, x5, [x1]\n cbnz w6, 1b", 0, m, 0,
            &sr);
    check("ldxr SR,[x1]", scratch_memory[0] == 44 && sr == 43);
}

/* The register stays live across many blocks. */
static void loops(void)
{
    uint64_t sr;
    uint64_t r = RUN("1: add " SR ", " SR ", #3\n ldr x5, [x2, #8]\n add x0, x0, x5\n sub x1, x1, #1\n"
                     " cbnz x1, 1b",
                     7, 1000000, table, &sr);
    check("live across 1e6 blocks", sr == 7 + 3000000ull && r == 1000000 * table[1]);
    r = RUN("1: ldr x5, [" SR ", #8]\n add x0, x0, x5\n sub x1, x1, #1\n cbnz x1, 1b", table, 1000000,
            0, &sr);
    check("1e6 loads based on SR", sr == (uint64_t)table && r == 1000000 * table[1]);
}

/* Faults: the handler must see the application's registers at the faulting
 * instruction, and what it writes to the frame must take effect. */
extern char fault_load[], fault_pair[], fault_store[], fault_into[], fault_post[], fault_x18[];
uint64_t fault_run(uint64_t which, uint64_t sr, uint64_t x1, uint64_t *out);
__asm__(".text\n .global fault_run, fault_load, fault_pair, fault_store, fault_into, fault_post, fault_x18\n"
        " .type fault_run, %function\n"
        "fault_run:\n"
        " stp x29, x30, [sp, #-48]!\n stp " SR ", x19, [sp, #16]\n str x3, [sp, #32]\n"
        " mov " SR ", x1\n mov x1, x2\n mov x19, x0\n"
        " mov x0, #0xa0\n mov x2, #0xa2\n mov x3, #0xa3\n mov x4, #0xa4\n mov x5, #0xa5\n"
        " mov x18, #0x18a\n"
        " cmp x19, #0\n b.eq fault_load\n cmp x19, #1\n b.eq fault_pair\n"
        " cmp x19, #2\n b.eq fault_store\n cmp x19, #3\n b.eq fault_into\n"
        " cmp x19, #4\n b.eq fault_post\n b fault_x18\n"
        "fault_load:\n ldr x1, [" SR ", #8]\n b 9f\n"
        "fault_pair:\n ldp x1, x2, [" SR ", #16]\n b 9f\n"
        "fault_store:\n str " SR ", [x1, #8]\n b 9f\n"
        "fault_into:\n ldr " SR ", [x1, #8]\n b 9f\n"
        "fault_post:\n ldr x1, [" SR "], #8\n b 9f\n"
        "fault_x18:\n ldr x18, [" SR ", #8]\n mov x1, x18\n"
        "9: ldr x6, [sp, #32]\n str x1, [x6]\n str x2, [x6, #8]\n str " SR ", [x6, #16]\n"
        " add x0, x0, x2\n add x0, x0, x3\n add x0, x0, x4\n add x0, x0, x5\n"
        " ldp " SR ", x19, [sp, #16]\n ldp x29, x30, [sp], #48\n ret\n");

#define BAD 0x10000ull
static struct {
    uint64_t pc, sr, x1, fix_reg, fix_value;
    int seen, good;
} expect;

static void on_fault(int sig, siginfo_t *info, void *context)
{
    ucontext_t *uc = context;
    (void)sig;
    (void)info;
    expect.seen++;
    expect.good = uc->uc_mcontext.pc == expect.pc && uc->uc_mcontext.regs[SRN] == expect.sr &&
        uc->uc_mcontext.regs[1] == expect.x1 && uc->uc_mcontext.regs[0] == 0xa0 &&
        uc->uc_mcontext.regs[3] == 0xa3 && uc->uc_mcontext.regs[4] == 0xa4 &&
        uc->uc_mcontext.regs[5] == 0xa5 && uc->uc_mcontext.regs[18] == 0x18a &&
        (expect.pc == (uint64_t)fault_pair || uc->uc_mcontext.regs[2] == 0xa2);
    if (!expect.good)
        printf("  frame: pc %llx (want %llx) SR %llx x1 %llx x0 %llx x2 %llx x3 %llx x4 %llx x5 %llx x18 %llx\n",
               (unsigned long long)uc->uc_mcontext.pc, (unsigned long long)expect.pc,
               (unsigned long long)uc->uc_mcontext.regs[SRN], (unsigned long long)uc->uc_mcontext.regs[1],
               (unsigned long long)uc->uc_mcontext.regs[0], (unsigned long long)uc->uc_mcontext.regs[2],
               (unsigned long long)uc->uc_mcontext.regs[3], (unsigned long long)uc->uc_mcontext.regs[4],
               (unsigned long long)uc->uc_mcontext.regs[5],
               (unsigned long long)uc->uc_mcontext.regs[18]);
    if (expect.seen > 3)
        _exit(99);
    uc->uc_mcontext.regs[expect.fix_reg] = expect.fix_value;
}

static void faults(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = on_fault;
    action.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &action, NULL);
    sigaction(SIGBUS, &action, NULL);
    uint64_t out[3], r;
    uint64_t t = (uint64_t)table, m = (uint64_t)scratch_memory;

    expect = (typeof(expect)){ (uint64_t)fault_load, BAD, 0xb1, SRN, t, 0, 0 };
    r = fault_run(0, BAD, 0xb1, out);
    check("fault in ldr x1,[SR,#8]: frame", expect.seen == 1 && expect.good);
    check("fault in ldr x1,[SR,#8]: resume", out[0] == table[1] && out[2] == t &&
                                                 r == 0xa0 + 0xa2 + 0xa3 + 0xa4 + 0xa5);

    expect = (typeof(expect)){ (uint64_t)fault_pair, BAD, 0xb1, SRN, t, 0, 0 };
    r = fault_run(1, BAD, 0xb1, out);
    check("fault in ldp x1,x2,[SR,#16]: frame", expect.seen == 1 && expect.good);
    check("fault in ldp x1,x2,[SR,#16]: resume", out[0] == table[2] && out[1] == table[3] &&
                                                     out[2] == t);

    memset(scratch_memory, 0, sizeof(scratch_memory));
    expect = (typeof(expect)){ (uint64_t)fault_store, 0xfeed, BAD, 1, m, 0, 0 };
    r = fault_run(2, 0xfeed, BAD, out);
    check("fault in str SR,[x1,#8]: frame", expect.seen == 1 && expect.good);
    check("fault in str SR,[x1,#8]: resume", scratch_memory[1] == 0xfeed && out[2] == 0xfeed &&
                                                 r == 0xa0 + 0xa2 + 0xa3 + 0xa4 + 0xa5);

    expect = (typeof(expect)){ (uint64_t)fault_into, 0xfeed, BAD, 1, t, 0, 0 };
    r = fault_run(3, 0xfeed, BAD, out);
    check("fault in ldr SR,[x1,#8]: frame", expect.seen == 1 && expect.good);
    check("fault in ldr SR,[x1,#8]: resume", out[2] == table[1] &&
                                                 r == 0xa0 + 0xa2 + 0xa3 + 0xa4 + 0xa5);

    expect = (typeof(expect)){ (uint64_t)fault_post, BAD, 0xb1, SRN, t, 0, 0 };
    r = fault_run(4, BAD, 0xb1, out);
    check("fault in ldr x1,[SR],#8: frame", expect.seen == 1 && expect.good);
    check("fault in ldr x1,[SR],#8: resume", out[0] == table[0] && out[2] == t + 8);

    expect = (typeof(expect)){ (uint64_t)fault_x18, BAD, 0xb1, SRN, t, 0, 0 };
    r = fault_run(5, BAD, 0xb1, out);
    check("fault in ldr x18,[SR,#8]: frame", expect.seen == 1 && expect.good);
    check("fault in ldr x18,[SR,#8]: resume", out[0] == table[1] && out[2] == t);
    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
}

/* Asynchronous signals while a thread runs instructions that name the
 * register: every frame must show the application's value, and a handler that
 * clobbers the register must not leak into the interrupted code. */
static _Atomic uint64_t signals_taken, signal_bad, loop_done, loop_errors;
/* scratch_memory[LIVE] is nonzero exactly while the loop below holds its value in SR. */
enum { LIVE = 12 };
static uint64_t loop_base;

static void on_signal(int sig, siginfo_t *info, void *context)
{
    ucontext_t *uc = context;
    (void)sig;
    (void)info;
    if (*(volatile uint64_t *)&scratch_memory[LIVE] != 0) {
        uint64_t sr = uc->uc_mcontext.regs[SRN];
        if (sr != loop_base && sr != loop_base + 8 && sr != table[2])
            atomic_fetch_add(&signal_bad, 1);
    }
    /* Clobber the register here; sigreturn restores the frame's. */
    __asm__ volatile("mov " SR ", #0x666" : : : SR);
    atomic_fetch_add(&signals_taken, 1);
}

static void *signalled_loop(void *argument)
{
    uint64_t sr;
    (void)argument;
    loop_base = (uint64_t)table;
    while (!atomic_load(&loop_done)) {
        uint64_t r = RUN("mov x9, #2000\n str x9, [x2, #32]\n"
                         "1: ldr x5, [" SR ", #8]\n add x0, x0, x5\n"
                         " mov x6, " SR "\n ldr x7, [x6, #8]\n sub x0, x0, x7\n"
                         " ldr x5, [" SR "], #8\n ldr x5, [" SR ", #-8]!\n"
                         " stp x1, " SR ", [x2]\n ldp x1, x7, [x2]\n sub x7, x7, " SR
                         "\n add x0, x0, x7\n"
                         " mov x10, " SR "\n ldr " SR ", [" SR ", #16]\n mov " SR ", x10\n"
                         " sub x9, x9, #1\n cbnz x9, 1b\n str xzr, [x2, #32]",
                         table, 0, scratch_memory + 8, &sr);
        if (r != 0 || sr != (uint64_t)table)
            atomic_fetch_add(&loop_errors, 1);
    }
    return NULL;
}

static void *flushing_loop(void *argument)
{
    /* Each icache flush makes DynamoRIO suspend every thread and translate it. */
    uint32_t *page = argument;
    while (!atomic_load(&loop_done)) {
        /* Rewrite and run a routine there, so there is translated code to drop. */
        page[0] = 0xd65f03c0; /* ret */
        __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %0\n dsb ish\n isb" : : "r"(page) : "memory");
        ((void (*)(void))page)();
        syscall(SYS_sched_yield);
    }
    return NULL;
}

static void signals(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = on_signal;
    action.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &action, NULL);
    char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS,
                      -1, 0);
    pthread_t runner, flusher;
    pthread_create(&runner, NULL, signalled_loop, NULL);
    pthread_create(&flusher, NULL, flushing_loop, page);
    for (uint64_t sent = 0; sent < 3000; sent++) {
        pthread_kill(runner, SIGUSR1);
        while (atomic_load(&signals_taken) <= sent)
            syscall(SYS_sched_yield);
    }
    atomic_store(&loop_done, 1);
    pthread_join(runner, NULL);
    pthread_join(flusher, NULL);
    check("3000 signals: frames show the app's SR", atomic_load(&signal_bad) == 0);
    check("3000 signals and flushes: loop results", atomic_load(&loop_errors) == 0);
}

/* A forked child and new threads get the register as the kernel would give it. */
static void *thread_body(void *argument)
{
    uint64_t sr, id = (uint64_t)argument;
    uint64_t r = RUN("1: add " SR ", " SR ", #1\n ldr x5, [x2, " SR ", lsl #3]\n add x0, x0, x5\n"
                     " sub " SR ", " SR ", #1\n sub x1, x1, #1\n cbnz x1, 1b",
                     id, 200000, table, &sr);
    return (void *)(uintptr_t)(sr == id && r == 200000 * table[id + 1]);
}

static void clones(void)
{
    uint64_t sr;
    /* clone(SIGCHLD) as a raw syscall, so the register is ours across it. */
    uint64_t r = RUN("mov x8, #220\n mov x0, #17\n mov x1, #0\n mov x2, #0\n mov x3, #0\n mov x4, #0\n"
                     " svc #0\n cbnz x0, 1f\n"
                     " mov x9, #0x4321\n cmp " SR ", x9\n cset w0, ne\n mov x8, #94\n svc #0\n"
                     "1:",
                     0x4321, 0, 0, &sr);
    int status = -1;
    waitpid((pid_t)r, &status, 0);
    check("fork: child sees SR", WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check("fork: parent keeps SR", sr == 0x4321);
    pthread_t threads[4];
    int good = 1;
    for (uint64_t i = 0; i < 4; i++)
        pthread_create(&threads[i], NULL, thread_body, (void *)i);
    for (int i = 0; i < 4; i++) {
        void *result;
        pthread_join(threads[i], &result);
        good &= result != NULL;
    }
    check("4 threads with their own SR", good);
}

static void pac(void)
{
    uint64_t sr;
    if (!(getauxval(AT_HWCAP) & (1ul << 30))) { /* HWCAP_PACA */
        printf("skip pointer authentication (no PACA)\n");
        return;
    }
    uint64_t r = RUN("mov x0, x1\n mov x5, x1\n mov x9, " SR "\n"
                     " .inst 0xdac10000 | (" STR(SRN) " << 5) | 0\n" /* pacia x0, SR */
                     " .inst 0xdac10000 | (9 << 5) | 5\n"            /* pacia x5, x9 */
                     " sub x0, x0, x5",
                     0x1234567, 0x400000, 0, &sr);
    check("pacia with SR as modifier", r == 0 && sr == 0x1234567);
    r = RUN("mov " SR ", x1\n mov x5, x1\n"
            " .inst 0xdac10000 | (2 << 5) | " STR(SRN) "\n" /* pacia SR, x2 */
            " .inst 0xdac10000 | (2 << 5) | 5\n"            /* pacia x5, x2 */
            " sub x0, " SR ", x5\n"
            " .inst 0xdac11000 | (2 << 5) | " STR(SRN) "\n", /* autia SR, x2 */
            0, 0x400000, 0x99, &sr);
    check("pacia/autia of SR", r == 0 && sr == 0x400000);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    shapes();
    loops();
    faults();
    signals();
    clones();
    pac();
    printf("%d failures\n", failures);
    return failures;
}
