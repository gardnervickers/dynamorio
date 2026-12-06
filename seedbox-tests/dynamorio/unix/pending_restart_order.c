/* Two signals queued at one interrupted read: the higher one's handler has
 * SA_RESTART, the lower one's does not.  Natively the kernel settles the read
 * once, for the first handler it runs, and the other handler's frame interrupts
 * that one; both handlers run before the thread goes on, and their sigreturns
 * leave its mask as it was.  A handler whose frame shows the read failed with
 * EINTR (just past its syscall instruction) is followed by the read failing so.
 *
 * usage: pending_restart_order ITERATIONS
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#include <ucontext.h>

#define REQUIRE(x)                                                                  \
    do {                                                                            \
        if (!(x)) {                                                                 \
            fprintf(stderr, "%s:%d: %s errno=%d\n", __FILE__, __LINE__, #x, errno); \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

static int sig_lo, sig_hi, pipefd[2];
static pid_t main_tid;
static _Atomic long lo_count, hi_count;
static _Atomic int lo_saw_eintr;
static sem_t hi_ack, main_ready;

/* Whether the interrupted context is just past a syscall that failed with EINTR. */
static int
at_eintr_landing(ucontext_t *uc)
{
#if defined(__x86_64__)
    const unsigned char *pc = (const unsigned char *)uc->uc_mcontext.gregs[REG_RIP];
    return uc->uc_mcontext.gregs[REG_RAX] == -EINTR && pc[-2] == 0x0f && pc[-1] == 0x05;
#elif defined(__aarch64__)
    const unsigned int *pc = (const unsigned int *)uc->uc_mcontext.pc;
    return (long)uc->uc_mcontext.regs[0] == -EINTR && pc[-1] == 0xd4000001;
#else
#    error unsupported architecture
#endif
}

static void
h_lo(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)si;
    if (at_eintr_landing(uc))
        atomic_store(&lo_saw_eintr, 1);
    atomic_fetch_add(&lo_count, 1);
}

static void
h_hi(int sig)
{
    (void)sig;
    atomic_fetch_add(&hi_count, 1);
    sem_post(&hi_ack);
}

/* Positive readiness: the kernel reports the main thread inside read(). */
static int
main_in_read(void)
{
    char path[64], buf[64];
    snprintf(path, sizeof(path), "/proc/self/task/%d/syscall", main_tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    REQUIRE(fd >= 0);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    REQUIRE(close(fd) == 0);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    return strtol(buf, NULL, 10) == SYS_read && strchr(buf, ' ') != NULL;
}

static long iterations;

static void *
sender(void *arg)
{
    (void)arg;
    sigset_t all;
    sigfillset(&all);
    REQUIRE(pthread_sigmask(SIG_SETMASK, &all, NULL) == 0);
    for (long i = 0; i < iterations; i++) {
        int rc;
        do {
            rc = sem_wait(&main_ready);
        } while (rc < 0 && errno == EINTR);
        REQUIRE(rc == 0);
        while (!main_in_read())
            ;
        REQUIRE(syscall(SYS_tgkill, getpid(), main_tid, sig_hi) == 0);
        /* Vary where the second signal finds the first one's delivery; the
         * outcome does not depend on it.
         */
        for (volatile long spin = (i * 7919) % 200000; spin > 0; spin--)
            ;
        REQUIRE(syscall(SYS_tgkill, getpid(), main_tid, sig_lo) == 0);
        do {
            rc = sem_wait(&hi_ack);
        } while (rc < 0 && errno == EINTR);
        REQUIRE(rc == 0);
        REQUIRE(write(pipefd[1], "x", 1) == 1);
    }
    return NULL;
}

int
main(int argc, char **argv)
{
    REQUIRE(argc == 2);
    iterations = strtol(argv[1], NULL, 10);
    REQUIRE(iterations > 0);
    sig_lo = SIGRTMIN + 1;
    sig_hi = SIGRTMIN + 2;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = h_lo;
    sa.sa_flags = SA_SIGINFO;
    REQUIRE(sigaction(sig_lo, &sa, NULL) == 0);
    sa.sa_handler = h_hi;
    sa.sa_flags = SA_RESTART;
    REQUIRE(sigaction(sig_hi, &sa, NULL) == 0);
    REQUIRE(pipe(pipefd) == 0);
    REQUIRE(sem_init(&hi_ack, 0, 0) == 0 && sem_init(&main_ready, 0, 0) == 0);
    main_tid = (pid_t)syscall(SYS_gettid);
    pthread_t t;
    REQUIRE(pthread_create(&t, NULL, sender, NULL) == 0);
    long eintr = 0, restarted = 0;
    for (long i = 1; i <= iterations; i++) {
        atomic_store(&lo_saw_eintr, 0);
        REQUIRE(sem_post(&main_ready) == 0);
        char b;
        ssize_t n = read(pipefd[0], &b, 1);
        if (atomic_load(&lo_saw_eintr) && n >= 0) {
            fprintf(stderr, "iteration %ld: the read went on after its EINTR handler\n",
                    i);
            return 1;
        }
        if (n < 0 && errno == EINTR) {
            eintr++;
            n = read(pipefd[0], &b, 1);
        } else
            restarted++;
        REQUIRE(n == 1);
        sigset_t cur;
        REQUIRE(pthread_sigmask(SIG_BLOCK, NULL, &cur) == 0);
        long lo = atomic_load(&lo_count), hi = atomic_load(&hi_count);
        if (lo != i || hi != i || sigismember(&cur, sig_lo) ||
            sigismember(&cur, sig_hi)) {
            fprintf(
                stderr,
                "iteration %ld: lo handler ran %ld, hi %ld; mask blocks lo %d hi %d\n", i,
                lo, hi, sigismember(&cur, sig_lo), sigismember(&cur, sig_hi));
            return 1;
        }
    }
    REQUIRE(pthread_join(t, NULL) == 0);
    fprintf(stderr, "pending_restart_order: eintr=%ld restarted=%ld\n", eintr, restarted);
    printf("pending restart order iterations=%ld\nOK\n", iterations);
    return 0;
}
