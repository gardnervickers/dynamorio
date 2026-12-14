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


/* Threads blocked in futex waits are woken while another thread's IC IVAU
 * flushes are in flight.  With -park_futex_waits a synch-all flush counts a
 * thread blocked in a futex wait as synched without suspending it
 * (os_park_pre()); a wake that lands during such a flush must not let the
 * thread run code the flush is deleting (os_park_post() waits for the flush).
 *
 * The writer, for each generation G: waits until every waiter acknowledged
 * G - 1, rewrites every site's immediate to G with per-site maintenance (each
 * a synch-all, since the waiters ran the sites), executes ISB, calls every
 * site itself (each must return G) and release-stores G.  A waker loops,
 * bumping each waiter's futex word and waking it, with no pacing against the
 * writer, so wakes fall before, during and after the flushes.  Each waiter
 * loops: futex-wait while its word is unchanged, acquire the generation G,
 * execute ISB, call every site and require G or G + 1, acknowledge G.  The
 * protocol is valid natively too.  Pacing is by acknowledgements only.
 */

#include "tools.h"
#ifndef LINUX
#    error Only Linux is supported.
#endif
#ifndef AARCH64
#    error Only AArch64 is supported.
#endif
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SITES 16
#define WAITERS 6
#define GENS 400
#define PAGE 4096

typedef uint64_t (*site_t)(void);

static uint32_t *code;
static _Atomic uint32_t published;
static _Atomic uint32_t acked[WAITERS];
static _Atomic uint32_t word[WAITERS];
static atomic_int done;
static atomic_int bad;

static uint32_t
movz_x0(uint32_t imm)
{
    return 0xd2800000u | (imm & 0xffffu) << 5;
}

static void
sync_line(uint32_t *w)
{
    __asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish"
                     :
                     : "r"(w)
                     : "memory");
}

static uint64_t
call_site(int k)
{
    return ((site_t)(code + 2 * k))();
}

static void
futex_wait(_Atomic uint32_t *addr, uint32_t val)
{
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT_PRIVATE, val, NULL, NULL, 0);
}

static void
futex_wake(_Atomic uint32_t *addr)
{
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}

static void *
waiter(void *arg)
{
    int me = (int)(intptr_t)arg;
    uint32_t seen = atomic_load_explicit(&word[me], memory_order_acquire);
    while (!atomic_load_explicit(&done, memory_order_acquire)) {
        while (atomic_load_explicit(&word[me], memory_order_acquire) == seen &&
               !atomic_load_explicit(&done, memory_order_acquire))
            futex_wait(&word[me], seen);
        seen = atomic_load_explicit(&word[me], memory_order_acquire);
        uint32_t gen = atomic_load_explicit(&published, memory_order_acquire);
        __asm__ volatile("isb" : : : "memory");
        for (int k = 0; k < SITES; k++) {
            uint64_t v = call_site(k);
            if (v != (gen & 0xffff) && v != ((gen + 1) & 0xffff)) {
                if (atomic_fetch_add(&bad, 1) < 5)
                    print("waiter: site %d returned %d in generation %d\n", k, (int)v,
                          (int)gen);
            }
        }
        atomic_store_explicit(&acked[me], gen, memory_order_release);
    }
    return NULL;
}

static void *
waker(void *arg)
{
    while (!atomic_load_explicit(&done, memory_order_acquire)) {
        for (int i = 0; i < WAITERS; i++) {
            atomic_fetch_add_explicit(&word[i], 1, memory_order_release);
            futex_wake(&word[i]);
        }
        sched_yield();
    }
    for (int i = 0; i < WAITERS; i++) {
        atomic_fetch_add_explicit(&word[i], 1, memory_order_release);
        futex_wake(&word[i]);
    }
    return NULL;
}

static void
wait_for_acks(uint32_t gen)
{
    for (int i = 0; i < WAITERS; i++) {
        while (atomic_load_explicit(&acked[i], memory_order_acquire) < gen)
            sched_yield();
    }
}

int
main(void)
{
    pthread_t waiters[WAITERS], wk;
    uint32_t gen = 1;
    code = mmap(NULL, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) {
        print("mmap failed\n");
        return 1;
    }
    for (int k = 0; k < SITES; k++) {
        code[2 * k] = movz_x0(gen);
        code[2 * k + 1] = 0xd65f03c0u; /* ret */
        sync_line(code + 2 * k);
    }
    __asm__ volatile("isb" : : : "memory");
    atomic_store_explicit(&published, gen, memory_order_release);
    for (int i = 0; i < WAITERS; i++)
        pthread_create(&waiters[i], NULL, waiter, (void *)(intptr_t)i);
    pthread_create(&wk, NULL, waker, NULL);
    for (int g = 1; g < GENS; g++) {
        wait_for_acks(gen);
        gen++;
        for (int k = 0; k < SITES; k++) {
            code[2 * k] = movz_x0(gen);
            sync_line(code + 2 * k);
        }
        __asm__ volatile("isb" : : : "memory");
        for (int k = 0; k < SITES; k++) {
            uint64_t v = call_site(k);
            if (v != (gen & 0xffff)) {
                if (atomic_fetch_add(&bad, 1) < 5)
                    print("writer: site %d returned %d in generation %d\n", k, (int)v,
                          (int)gen);
            }
        }
        atomic_store_explicit(&published, gen, memory_order_release);
    }
    wait_for_acks(gen);
    atomic_store_explicit(&done, 1, memory_order_release);
    pthread_join(wk, NULL);
    for (int i = 0; i < WAITERS; i++)
        pthread_join(waiters[i], NULL);
    print("bad: %d\n", atomic_load(&bad));
    print("All done\n");
    return 0;
}
