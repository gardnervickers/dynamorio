/* **********************************************************
 * Copyright (c) 2026 Google, Inc.  All rights reserved.
 * **********************************************************/

/*
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * * Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 *
 * * Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 *
 * * Neither the name of Google, Inc. nor the names of its contributors may be
 *   used to endorse or promote products derived from this software without
 *   specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL GOOGLE, INC. OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

/* Synch and signals at the run-time syscall-number test (AArch64 Linux).
 *
 * A syscall whose number x8 gets at run time (glibc's cancellable read, Go's
 * syscall.Syscall) runs in the code cache behind a test of x8 that computes in
 * x0 and x1, which it spills first and restores on each of its two paths.  A
 * thread anywhere in that test, or blocked at its svc, must have full state, or
 * a synchall retries forever while a peer is blocked in a read, and a signal
 * frame carries DR's registers:
 *  1. a signal to a reader blocked at the svc sees the app's registers;
 *  2. 100 times, an IC IVAU flush (a synchall) completes while a reader is
 *     positively observed blocked at the svc, and the read then consumes
 *     exactly the one byte written after the flush;
 *  3. flushes, which relocate a thread looping through the test, and signals
 *     leave its registers intact.  The loop alternates an ignorable syscall
 *     (getppid, which runs in the cache) and one DR handles (close, which
 *     leaves through the test's other path).
 * The syscall is issued by sc_call() below with every register it does not use
 * as an argument set to a sentinel, the stolen register among them.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#define SIGNAL_ROUNDS 4
#define FLUSH_ROUNDS 100
#define READ_ROUNDS (SIGNAL_ROUNDS + FLUSH_ROUNDS)
#define LOOP_FLUSHES 400
#define SENTINEL 0x5e5e000000000000ULL

/* long sc_call(long a0, long a1, long a2, const long *nr, uint64_t out[29])
 * Issues syscall *nr (loaded into x8 from memory, so its number is known only at
 * run time) at sc_call_svc with x3-x7, x10-x17 and x19-x28 set to SENTINEL + n
 * and x9 to SENTINEL, then stores x0-x28 to out and returns x0.
 */
void
flush_line(void *p);
long
sc_call(long a0, long a1, long a2, const long *nr, uint64_t *out);
extern char sc_call_svc[];
__asm__(".text\n"
    ".global sc_call\n"
    ".type sc_call, %function\n"
    "sc_call:\n"
    "    sub sp, sp, #128\n"
    "    stp x29, x30, [sp, #0]\n"
    "    stp x19, x20, [sp, #16]\n"
    "    stp x21, x22, [sp, #32]\n"
    "    stp x23, x24, [sp, #48]\n"
    "    stp x25, x26, [sp, #64]\n"
    "    stp x27, x28, [sp, #80]\n"
    "    str x4, [sp, #96]\n"
    "    ldr x8, [x3]\n"
    "    movz x9, #0x5e5e, lsl #48\n"
    "    add x3, x9, #3\n"
    "    add x4, x9, #4\n"
    "    add x5, x9, #5\n"
    "    add x6, x9, #6\n"
    "    add x7, x9, #7\n"
    "    add x10, x9, #10\n"
    "    add x11, x9, #11\n"
    "    add x12, x9, #12\n"
    "    add x13, x9, #13\n"
    "    add x14, x9, #14\n"
    "    add x15, x9, #15\n"
    "    add x16, x9, #16\n"
    "    add x17, x9, #17\n"
    "    add x19, x9, #19\n"
    "    add x20, x9, #20\n"
    "    add x21, x9, #21\n"
    "    add x22, x9, #22\n"
    "    add x23, x9, #23\n"
    "    add x24, x9, #24\n"
    "    add x25, x9, #25\n"
    "    add x26, x9, #26\n"
    "    add x27, x9, #27\n"
    "    add x28, x9, #28\n"
    ".global sc_call_svc\n"
    "sc_call_svc:\n"
    "    svc #0\n"
    "    str x9, [sp, #104]\n"
    "    ldr x9, [sp, #96]\n"
    "    stp x0, x1, [x9, #0]\n"
    "    stp x2, x3, [x9, #16]\n"
    "    stp x4, x5, [x9, #32]\n"
    "    stp x6, x7, [x9, #48]\n"
    "    stp x8, x9, [x9, #64]\n"
    "    stp x10, x11, [x9, #80]\n"
    "    stp x12, x13, [x9, #96]\n"
    "    stp x14, x15, [x9, #112]\n"
    "    stp x16, x17, [x9, #128]\n"
    "    stp x18, x19, [x9, #144]\n"
    "    stp x20, x21, [x9, #160]\n"
    "    stp x22, x23, [x9, #176]\n"
    "    stp x24, x25, [x9, #192]\n"
    "    stp x26, x27, [x9, #208]\n"
    "    str x28, [x9, #224]\n"
    "    ldr x10, [sp, #104]\n"
    "    str x10, [x9, #72]\n"
    "    ldp x19, x20, [sp, #16]\n"
    "    ldp x21, x22, [sp, #32]\n"
    "    ldp x23, x24, [sp, #48]\n"
    "    ldp x25, x26, [sp, #64]\n"
    "    ldp x27, x28, [sp, #80]\n"
    "    ldp x29, x30, [sp, #0]\n"
    "    add sp, sp, #128\n"
    "    ret\n"
    ".size sc_call, .-sc_call\n"
    /* An explicit IC IVAU: __builtin___clear_cache skips it when CTR_EL0.DIC is set. */
    ".global flush_line\n"
    ".type flush_line, %function\n"
    "flush_line:\n"
    "    dc cvau, x0\n"
    "    dsb ish\n"
    "    ic ivau, x0\n"
    "    dsb ish\n"
    "    isb\n"
    "    ret\n"
    ".size flush_line, .-flush_line\n");

static int
sentinel_mismatches(const uint64_t *r)
{
    int bad = 0;
    for (int i = 3; i <= 28; i++) {
        if (i == 8 || i == 18)
            continue;
        if (r[i] != (i == 9 ? SENTINEL : SENTINEL + i))
            bad++;
    }
    return bad;
}

static const long nr_read = SYS_read;
static const long nr_loop[2] = { SYS_getppid, SYS_close };
static int data_pipe[2], ack_pipe[2];
static unsigned char read_byte;
static atomic_int reader_tid;
static atomic_long loop_iters;
static atomic_int stop_loop;
static long ppid;
static int read_errors, loop_errors;

/* What the handler checks: 1 for a reader blocked in read, 3 for the loop. */
static volatile int mode;
static atomic_int handled;
static volatile int frames_checked, frame_errors;

static void
handler(int sig, siginfo_t *info, void *ucxt)
{
    ucontext_t *uc = (ucontext_t *)ucxt;
    uint64_t *r = (uint64_t *)uc->uc_mcontext.regs;
    (void)sig;
    (void)info;
    if (uc->uc_mcontext.pc == (uint64_t)sc_call_svc) {
        int bad = sentinel_mismatches(r);
        if (mode == 1) {
            /* The kernel rewinds an interrupted read to the svc for SA_RESTART. */
            bad += r[0] != (uint64_t)data_pipe[0] || r[1] != (uint64_t)&read_byte ||
                r[2] != 1 || r[8] != SYS_read;
        } else {
            bad += r[0] != (uint64_t)-1 || r[1] != 0 || r[2] != 0 ||
                (r[8] != SYS_getppid && r[8] != SYS_close);
        }
        frames_checked++;
        if (bad != 0)
            frame_errors++;
    } else if (mode == 1)
        frame_errors++; /* a blocked reader must be at the svc */
    atomic_fetch_add(&handled, 1);
}

static void *
reader(void *arg)
{
    (void)arg;
    atomic_store(&reader_tid, (int)syscall(SYS_gettid));
    for (int i = 0; i < READ_ROUNDS; i++) {
        uint64_t out[29];
        read_byte = 0xff;
        long res = sc_call(data_pipe[0], (long)&read_byte, 1, &nr_read, out);
        if (res != 1 || read_byte != (unsigned char)i || out[1] != (uint64_t)&read_byte ||
            out[2] != 1 || sentinel_mismatches(out) != 0)
            read_errors++;
        char ack = 0;
        if (write(ack_pipe[1], &ack, 1) != 1)
            read_errors++;
    }
    return NULL;
}

static void *
looper(void *arg)
{
    (void)arg;
    for (long i = 0; !atomic_load(&stop_loop); i++) {
        uint64_t out[29];
        long res = sc_call(-1, 0, 0, &nr_loop[i & 1], out);
        if (res != ((i & 1) == 0 ? ppid : -EBADF) || out[1] != 0 || out[2] != 0 ||
            sentinel_mismatches(out) != 0)
            loop_errors++;
        atomic_fetch_add(&loop_iters, 1);
    }
    return NULL;
}

/* Positive readiness: the kernel reports the thread inside read() on our pipe. */
static void
wait_blocked_in_read(int tid, int fd)
{
    char path[64], buf[256];
    snprintf(path, sizeof(path), "/proc/self/task/%d/syscall", tid);
    for (;;) {
        int f = open(path, O_RDONLY);
        ssize_t n = f < 0 ? -1 : read(f, buf, sizeof(buf) - 1);
        if (f >= 0)
            close(f);
        if (n > 0) {
            long nr;
            unsigned long a0;
            buf[n] = '\0';
            if (sscanf(buf, "%ld 0x%lx", &nr, &a0) == 2 && nr == SYS_read &&
                a0 == (unsigned long)fd)
                return;
        }
        sched_yield();
    }
}

static uint32_t *code;
static int jit_errors;

/* Patches the immediate of "mov x0, #imm; ret", flushes it with an IC IVAU and
 * checks that the new code runs: a flush that completes is observed.
 */
static void
patch_and_flush(int i)
{
    long want = 42 + (i & 1);
    code[0] = 0xd2800000 | (uint32_t)want << 5; /* mov x0, #want */
    flush_line(code);
    if (((long (*)(void))code)() != want)
        jit_errors++;
}

static void
wait_handled(int before)
{
    while (atomic_load(&handled) == before)
        sched_yield();
}

int
main(void)
{
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_sigaction = handler;
    act.sa_flags = SA_SIGINFO | SA_RESTART;
    if (sigaction(SIGUSR1, &act, NULL) != 0 || pipe(data_pipe) != 0 || pipe(ack_pipe) != 0)
        return 1;
    code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED)
        return 1;
    code[1] = 0xd65f03c0; /* ret */
    patch_and_flush(0);
    ppid = getppid();

    /* 1 and 2: a reader blocked at the svc. */
    pthread_t thread;
    mode = 1;
    if (pthread_create(&thread, NULL, reader, NULL) != 0)
        return 1;
    while (atomic_load(&reader_tid) == 0)
        sched_yield();
    for (int i = 0; i < READ_ROUNDS; i++) {
        unsigned char byte = (unsigned char)i;
        char ack;
        wait_blocked_in_read(atomic_load(&reader_tid), data_pipe[0]);
        if (i < SIGNAL_ROUNDS) {
            int before = atomic_load(&handled);
            pthread_kill(thread, SIGUSR1);
            wait_handled(before);
            wait_blocked_in_read(atomic_load(&reader_tid), data_pipe[0]);
        } else
            patch_and_flush(i);
        if (write(data_pipe[1], &byte, 1) != 1 || read(ack_pipe[0], &ack, 1) != 1)
            return 1;
    }
    pthread_join(thread, NULL);
    fcntl(data_pipe[0], F_SETFL, O_NONBLOCK);
    char extra;
    bool drained = read(data_pipe[0], &extra, 1) == -1 && errno == EAGAIN;
    printf("signal at a blocked read: %s\n",
           frames_checked == SIGNAL_ROUNDS && frame_errors == 0 ? "frames exact"
                                                                : "frames WRONG");
    printf("flushes with a blocked read: %s\n",
           read_errors == 0 && jit_errors == 0 && drained ? "one byte per read"
                                                          : "WRONG");

    /* 3: a thread looping through the test. */
    mode = 3;
    frame_errors = 0;
    if (pthread_create(&thread, NULL, looper, NULL) != 0)
        return 1;
    for (int k = 0; k < LOOP_FLUSHES; k++) {
        long seen = atomic_load(&loop_iters);
        while (atomic_load(&loop_iters) == seen)
            sched_yield();
        patch_and_flush(k);
        if (k % 4 == 0)
            pthread_kill(thread, SIGUSR1);
    }
    atomic_store(&stop_loop, 1);
    pthread_join(thread, NULL);
    printf("loop through the test: %s\n",
           loop_errors == 0 && frame_errors == 0 && jit_errors == 0 ? "registers intact"
                                                                    : "registers WRONG");
    return 0;
}
