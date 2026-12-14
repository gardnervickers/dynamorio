/* A SIGEV_THREAD_ID timer's signal belongs to its thread, like one from tgkill,
 * even while that thread blocks it.  Each round the main thread holds a lower
 * signal (from tgkill) and its timer's signal pending while blocking both, then
 * unblocks them at once.  The lower signal's handler runs first and blocks the
 * timer's signal (sa_mask); it sends itself a second signal, whose handler runs
 * nested and sends itself a third one that it blocks (sa_mask), so that one runs
 * as the nested handler returns, with the timer's signal still pending and
 * blocked.  The timer's signal waits until the lower handler returns, then runs on
 * the main thread.  Another thread with all four signals unblocked waits in read()
 * throughout and must never run the timer's handler.
 *
 * usage: timer_thread_directed ROUNDS
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define REQUIRE(c)                                                                  \
    do {                                                                            \
        if (!(c)) {                                                                 \
            fprintf(stderr, "%s:%d: %s errno=%d\n", __FILE__, __LINE__, #c, errno); \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

static int sig_lo, sig_nested, sig_timer, sig_after, quit_pipe[2], ready_pipe[2];
static pid_t main_tid;
static _Atomic long lo_runs, nested_runs, after_runs, timer_runs, timer_elsewhere,
    timer_inside_lo;
static _Atomic int in_lo;

static pid_t
gettid_raw(void)
{
    return (pid_t)syscall(SYS_gettid);
}

static void
h_lo(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)si;
    (void)uc;
    in_lo = 1;
    lo_runs++;
    /* Delivered before tgkill returns; its sigreturn restores our mask, which
     * blocks the timer's signal.
     */
    long before = after_runs;
    REQUIRE(syscall(SYS_tgkill, getpid(), main_tid, sig_nested) == 0);
    REQUIRE(after_runs == before + 1);
    in_lo = 0;
}

static void
h_nested(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)si;
    (void)uc;
    nested_runs++;
    /* Blocked here (sa_mask): delivered as this handler returns. */
    REQUIRE(syscall(SYS_tgkill, getpid(), main_tid, sig_after) == 0);
}

static void
h_after(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)si;
    (void)uc;
    after_runs++;
}

static void
h_timer(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)uc;
    if (si->si_code != SI_TIMER)
        return;
    if (gettid_raw() != main_tid)
        timer_elsewhere++;
    else if (in_lo)
        timer_inside_lo++;
    else
        timer_runs++;
}

static void *
other(void *arg)
{
    (void)arg;
    sigset_t none;
    sigemptyset(&none);
    REQUIRE(pthread_sigmask(SIG_SETMASK, &none, NULL) == 0);
    char b = 1;
    REQUIRE(write(ready_pipe[1], &b, 1) == 1);
    for (;;) {
        ssize_t n = read(quit_pipe[0], &b, 1);
        if (n == 1)
            break;
        REQUIRE(n < 0 && errno == EINTR);
    }
    return NULL;
}

static void
wait_pending(int sig)
{
    for (;;) {
        sigset_t pend;
        REQUIRE(sigpending(&pend) == 0);
        if (sigismember(&pend, sig))
            return;
    }
}

int
main(int argc, char **argv)
{
    REQUIRE(argc == 2);
    long rounds = atol(argv[1]);
    REQUIRE(rounds >= 1);
    sig_lo = SIGRTMIN + 2;
    sig_nested = SIGRTMIN + 4;
    sig_timer = SIGRTMIN + 10;
    sig_after = SIGRTMIN + 12;
    main_tid = gettid_raw();
    struct sigaction a;
    memset(&a, 0, sizeof(a));
    a.sa_sigaction = h_lo;
    a.sa_flags = SA_SIGINFO;
    sigemptyset(&a.sa_mask);
    sigaddset(&a.sa_mask, sig_timer);
    REQUIRE(sigaction(sig_lo, &a, NULL) == 0);
    a.sa_sigaction = h_nested;
    sigemptyset(&a.sa_mask);
    sigaddset(&a.sa_mask, sig_after);
    REQUIRE(sigaction(sig_nested, &a, NULL) == 0);
    a.sa_sigaction = h_after;
    sigemptyset(&a.sa_mask);
    REQUIRE(sigaction(sig_after, &a, NULL) == 0);
    a.sa_sigaction = h_timer;
    REQUIRE(sigaction(sig_timer, &a, NULL) == 0);
    REQUIRE(pipe(quit_pipe) == 0 && pipe(ready_pipe) == 0);

    sigset_t both, none;
    sigemptyset(&both);
    sigaddset(&both, sig_lo);
    sigaddset(&both, sig_timer);
    sigemptyset(&none);
    REQUIRE(pthread_sigmask(SIG_BLOCK, &both, NULL) == 0);
    pthread_t t;
    REQUIRE(pthread_create(&t, NULL, other, NULL) == 0);
    char b;
    REQUIRE(read(ready_pipe[0], &b, 1) == 1);

    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = sig_timer;
    sev._sigev_un._tid = main_tid;
    timer_t timer;
    REQUIRE(timer_create(CLOCK_MONOTONIC, &sev, &timer) == 0);
    for (long r = 0; r < rounds; r++) {
        /* One-shot, 1 us: pending as soon as it expires. */
        struct itimerspec once = { { 0, 0 }, { 0, 1000 } };
        REQUIRE(timer_settime(timer, 0, &once, NULL) == 0);
        wait_pending(sig_timer);
        REQUIRE(syscall(SYS_tgkill, getpid(), main_tid, sig_lo) == 0);
        wait_pending(sig_lo);
        REQUIRE(pthread_sigmask(SIG_SETMASK, &none, NULL) == 0);
        REQUIRE(pthread_sigmask(SIG_BLOCK, &both, NULL) == 0);
        if (lo_runs != r + 1 || nested_runs != r + 1 || after_runs != r + 1 ||
            timer_runs != r + 1 || timer_elsewhere != 0 || timer_inside_lo != 0) {
            printf("round %ld: lo %ld nested %ld after %ld timer %ld elsewhere %ld "
                   "inside_lo %ld FAIL\n",
                   r, (long)lo_runs, (long)nested_runs, (long)after_runs,
                   (long)timer_runs, (long)timer_elsewhere, (long)timer_inside_lo);
            return 1;
        }
    }
    REQUIRE(timer_delete(timer) == 0);
    b = 1;
    REQUIRE(write(quit_pipe[1], &b, 1) == 1);
    REQUIRE(pthread_join(t, NULL) == 0);
    printf("timer thread directed rounds=%ld\n", rounds);
    printf("OK\n");
    return 0;
}
