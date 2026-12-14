/* The process exits while other threads keep creating threads, so a new thread
 * is often between its clone and its first instruction when the exit begins.
 * Natively the exit kills it wherever it is.  At most LIVE_LEAVES created threads
 * are live at once.  Each round is a child process that exits that way; the
 * parent reaps them all.
 * usage: exit_during_clone ROUNDS
 */
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPAWNERS 2
#define LIVE_LEAVES 8
#define CREATED_BEFORE_EXIT 64

static _Atomic long created;
static sem_t ready, slots;

static void *
leaf(void *arg)
{
    sem_post(&slots);
    return arg;
}

static void *
spawner(void *arg)
{
    (void)arg;
    pthread_attr_t a;
    if (pthread_attr_init(&a) != 0 ||
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED) != 0)
        abort();
    for (;;) {
        while (sem_wait(&slots) != 0) {
            if (errno != EINTR)
                abort();
        }
        pthread_t t;
        int rc = pthread_create(&t, &a, leaf, NULL);
        if (rc == EAGAIN) {
            sem_post(&slots);
            continue;
        }
        if (rc != 0)
            abort();
        if (atomic_fetch_add(&created, 1) + 1 == CREATED_BEFORE_EXIT)
            sem_post(&ready);
    }
    return NULL;
}

static void
child(void)
{
    if (sem_init(&ready, 0, 0) != 0 || sem_init(&slots, 0, LIVE_LEAVES) != 0)
        abort();
    for (int i = 0; i < SPAWNERS; i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, spawner, NULL) != 0)
            abort();
    }
    while (sem_wait(&ready) != 0) {
        if (errno != EINTR)
            abort();
    }
    /* Exit with the spawners still creating threads. */
    exit(7);
}

int
main(int argc, char **argv)
{
    int rounds = argc > 1 ? atoi(argv[1]) : 50;
    if (rounds < 1)
        return 2;
    for (int r = 0; r < rounds; r++) {
        pid_t pid = fork();
        if (pid < 0)
            abort();
        if (pid == 0)
            child();
        int status;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 7) {
            printf("round %d: child status 0x%x FAIL\n", r, status);
            return 1;
        }
    }
    printf("exit during clone rounds=%d\n", rounds);
    printf("OK\n");
    return 0;
}
