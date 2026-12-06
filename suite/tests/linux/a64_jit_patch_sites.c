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

/* A JIT patching the immediates of code other threads are running, site by
 * site, with cache maintenance per site, as a garbage collector fixes the
 * object addresses in compiled code after moving the objects.  After the first
 * site's flush has emptied a page, the later sites' flushes find no fragment on
 * it, and DR skips their synchall (flush_pending_icache_lines()), unless a block
 * for the page is being built: the oracle checks that skip.
 *
 * Each pair of pages A, B holds SITES functions "movz x0, #G; ret" on B, and
 * one that starts at A's last word (a nop) and runs into B's first site, so a
 * block crossing from A into B reads B's first word.  The writer, for each
 * generation G: rewrites every site's immediate to G, each with DC CVAU, DSB
 * ISH, IC IVAU, DSB ISH; executes ISB and calls every site itself (each must
 * return G); then release-stores G.  EXECUTORS threads loop: acquire the
 * generation G, execute ISB, call every site, and require G or G + 1 from each
 * (the writer starts G + 1 only after every executor acknowledged G).  Every
 * GENS generations the writer moves to a fresh pair of pages, so blocks are
 * built for new code in every round.  The protocol is valid natively too.
 * Pacing is by acknowledgements only.
 */

#include "tools.h"
#ifndef LINUX
#    error Only Linux is supported.
#endif
#ifndef AARCH64
#    error Only AArch64 is supported.
#endif
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/mman.h>

#define SITES 24
#define EXECUTORS 3
#define PAIRS 40
#define GENS 150
#define PAGE 4096
#define WORDS (PAGE / 4)

typedef uint64_t (*site_t)(void);

static uint32_t *pairs[PAIRS];
/* The pair index in the high half, the generation in the low half. */
static _Atomic uint64_t published;
static _Atomic uint64_t acked[EXECUTORS];
static atomic_int done;
static atomic_int bad;

static uint32_t
movz_x0(uint32_t imm)
{
    return 0xd2800000u | (imm & 0xffffu) << 5;
}

/* Site k: B's word 2k (site 0 is also reached from A's last word). */
static uint32_t *
site_word(uint32_t *code, int k)
{
    return code + WORDS + 2 * k;
}

static void
sync_line(uint32_t *word)
{
    __asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish"
                     :
                     : "r"(word)
                     : "memory");
}

static uint64_t
call_site(uint32_t *code, int k)
{
    uint32_t *entry = k < 0 ? code + WORDS - 1 : site_word(code, k);
    return ((site_t)entry)();
}

static uint32_t *
new_pair(uint32_t gen)
{
    uint32_t *code = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) {
        print("mmap failed\n");
        exit(1);
    }
    for (int i = 0; i < 2 * WORDS; i++)
        code[i] = 0xd503201fu; /* nop */
    for (int k = 0; k < SITES; k++) {
        site_word(code, k)[0] = movz_x0(gen);
        site_word(code, k)[1] = 0xd65f03c0u; /* ret */
    }
    for (int i = 0; i < 2 * WORDS; i += 16)
        sync_line(code + i);
    __asm__ volatile("isb" : : : "memory");
    return code;
}

static void *
executor(void *arg)
{
    int me = (int)(intptr_t)arg;
    while (!atomic_load_explicit(&done, memory_order_acquire)) {
        uint64_t now = atomic_load_explicit(&published, memory_order_acquire);
        uint32_t gen = (uint32_t)now;
        uint32_t *code = pairs[now >> 32];
        __asm__ volatile("isb" : : : "memory");
        for (int k = -1; k < SITES; k++) {
            uint64_t v = call_site(code, k);
            if (v != (gen & 0xffff) && v != ((gen + 1) & 0xffff)) {
                if (atomic_fetch_add(&bad, 1) < 5)
                    print("executor: site %d returned %d in generation %d\n", k, (int)v,
                          (int)gen);
            }
        }
        atomic_store_explicit(&acked[me], gen, memory_order_release);
    }
    return NULL;
}

static void
wait_for_acks(uint32_t gen)
{
    for (int i = 0; i < EXECUTORS; i++) {
        while (atomic_load_explicit(&acked[i], memory_order_acquire) < gen)
            sched_yield();
    }
}

int
main(void)
{
    pthread_t threads[EXECUTORS];
    uint32_t gen = 1;
    pairs[0] = new_pair(gen);
    atomic_store_explicit(&published, gen, memory_order_release);
    for (int i = 0; i < EXECUTORS; i++)
        pthread_create(&threads[i], NULL, executor, (void *)(intptr_t)i);
    for (int p = 0; p < PAIRS; p++) {
        if (p > 0) {
            wait_for_acks(gen);
            gen++;
            pairs[p] = new_pair(gen);
            atomic_store_explicit(&published, (uint64_t)p << 32 | gen,
                                  memory_order_release);
        }
        uint32_t *code = pairs[p];
        for (int g = 1; g < GENS; g++) {
            wait_for_acks(gen);
            gen++;
            for (int k = 0; k < SITES; k++) {
                *site_word(code, k) = movz_x0(gen);
                sync_line(site_word(code, k));
            }
            __asm__ volatile("isb" : : : "memory");
            for (int k = -1; k < SITES; k++) {
                uint64_t v = call_site(code, k);
                if (v != (gen & 0xffff)) {
                    if (atomic_fetch_add(&bad, 1) < 5)
                        print("writer: site %d returned %d in generation %d\n", k, (int)v,
                              (int)gen);
                }
            }
            atomic_store_explicit(&published, (uint64_t)p << 32 | gen,
                                  memory_order_release);
        }
    }
    wait_for_acks(gen);
    atomic_store_explicit(&done, 1, memory_order_release);
    for (int i = 0; i < EXECUTORS; i++)
        pthread_join(threads[i], NULL);
    print("bad: %d\n", atomic_load(&bad));
    print("All done\n");
    return 0;
}
