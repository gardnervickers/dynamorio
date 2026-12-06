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
 * * Neither the name of VMware, Inc. nor the names of its contributors may be
 *   used to endorse or promote products derived from this software without
 *   specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL VMWARE, INC. OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

/* One thread spins in the code cache in blocks that hold a client's raw meta
 * instrs (instr_build_bits() with OP_UNDECODED, never decoded while the block is
 * built), while the main thread suspends every other thread from a clean call.
 * Suspending the spinner translates its state from the main thread: DR rebuilds
 * the spinner's fragment with the spinner's dcontext and walks it, and must not
 * decode those instrs into the main thread's heap (see translate_raw_meta.dll.c).
 *
 * Both threads act only on events: the spinner announces that it is spinning,
 * and the main thread tells it to stop after its rounds.
 */

#include "tools.h"
#include <pthread.h>
#include <stdint.h>

#define ROUNDS 200

static volatile int spinning, stop;
static volatile uint64_t spins;

static void *
spin(void *arg)
{
    uint64_t x = 1;
    spinning = 1;
    while (!stop) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        spins = spins + (x >> 63);
    }
    return arg;
}

/* The client suspends and resumes all other threads in front of this. */
__attribute__((noinline)) void
suspend_marker(void)
{
    __asm__ volatile("" ::: "memory");
}

int
main(int argc, char **argv)
{
    pthread_t thread;
    int i;
    if (pthread_create(&thread, NULL, spin, NULL) != 0) {
        print("pthread_create failed\n");
        return 1;
    }
    while (!spinning) {
        /* The spinner's start is a positive event; nothing to do until then. */
    }
    for (i = 0; i < ROUNDS; i++)
        suspend_marker();
    stop = 1;
    pthread_join(thread, NULL);
    print("all done\n");
    return 0;
}
