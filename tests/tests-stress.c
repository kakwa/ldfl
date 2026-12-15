#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#define _XOPEN_SOURCE 500
#define LDFL_CONFIG "rules-config.h"

#include <CUnit/CUnit.h>
#include <CUnit/Basic.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ldfl.c" // Include the library source: the rule engine and the libc wrappers under test.

#define STRESS_THREADS 8
#define STRESS_ITERATIONS 250

// Test fixture setup and teardown
static int setup(void) {
    return 0;
}

static int teardown(void) {
    return 0;
}

// One worker iteration: a full create/verify/rename/unlink cycle on a private
// path, plus the rule-protected paths (deny, RO, MEM_OPEN, MEM_DATA).
// Returns 0 on success, increments *errors on any unexpected behavior.
static int stress_worker_cycle(const char *workdir, int iteration, long *errors) {
    char path[256];
    char content[64];
    char buf[128];

    // 1. Create + write (path matches no rule: passthrough).
    snprintf(path, sizeof(path), "%s/f%d", workdir, iteration);
    int fd = open(path, O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        (*errors)++;
        return -1;
    }
    int len = snprintf(content, sizeof(content), "stress-%d-%d", iteration, (int)getpid());
    if (write(fd, content, len) != len) {
        (*errors)++;
        close(fd);
        return -1;
    }
    close(fd);

    // 2. Stat the file.
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size != len) {
        (*errors)++;
        return -1;
    }

    // 3. Read it back.
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        (*errors)++;
        return -1;
    }
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n != len || memcmp(buf, content, len) != 0) {
        (*errors)++;
        return -1;
    }

    // 4. Rename + unlink.
    char newpath[256];
    snprintf(newpath, sizeof(newpath), "%s/g%d", workdir, iteration);
    if (rename(path, newpath) != 0) {
        (*errors)++;
        return -1;
    }
    if (unlink(newpath) != 0) {
        (*errors)++;
        return -1;
    }

    // 5. DENY rule: every access fails with EACCES.
    errno = 0;
    fd    = open("denied/secret.txt", O_RDONLY);
    if (fd != -1 || errno != EACCES) {
        (*errors)++;
        if (fd >= 0)
            close(fd);
    }

    // 6. RO rule: writes fail with EROFS.
    errno = 0;
    fd    = open("readonly/file.txt", O_WRONLY | O_CREAT, 0644);
    if (fd != -1 || errno != EROFS) {
        (*errors)++;
        if (fd >= 0)
            close(fd);
    }

    // 7. MEM_OPEN rule: served by a fresh empty anonymous file.
    fd = open("memopen/empty.txt", O_RDONLY);
    if (fd < 0) {
        (*errors)++;
    } else {
        if (read(fd, buf, sizeof(buf)) != 0) {
            (*errors)++;
        }
        close(fd);
    }

    // 8. MEM_DATA rule: served by an anonymous file pre-filled with the blob.
    fd = open("memdata/blob.bin", O_RDONLY);
    if (fd < 0) {
        (*errors)++;
    } else {
        ssize_t bn = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (bn != (ssize_t)(sizeof(ldfl_test_blob) - 1) || memcmp(buf, ldfl_test_blob, bn) != 0) {
            (*errors)++;
        }
    }

    return 0;
}

typedef struct {
    int  id;
    long errors;
} stress_thread_arg_t;

static void *stress_thread(void *arg) {
    stress_thread_arg_t *ta = (stress_thread_arg_t *)arg;

    char workdir[64];
    snprintf(workdir, sizeof(workdir), "stress/t%d", ta->id);
    if (mkdir(workdir, 0755) != 0) {
        ta->errors++;
        return NULL;
    }

    for (int i = 0; i < STRESS_ITERATIONS; i++) {
        stress_worker_cycle(workdir, i, &ta->errors);
    }

    // Cleanup the private directory.
    char path[256];
    for (int i = 0; i < STRESS_ITERATIONS; i++) {
        snprintf(path, sizeof(path), "%s/f%d", workdir, i);
        unlink(path);
    }
    if (rmdir(workdir) != 0) {
        ta->errors++;
    }
    return NULL;
}

// Hammer the wrappers from multiple threads: rule matching, memfd creation
// and path rework must be stable under concurrency.
void test_stress_threads(void) {
    CU_ASSERT_EQUAL(mkdir("stress", 0755), 0);

    pthread_t           threads[STRESS_THREADS];
    stress_thread_arg_t args[STRESS_THREADS];

    for (int i = 0; i < STRESS_THREADS; i++) {
        args[i].id     = i;
        args[i].errors = 0;
        CU_ASSERT_EQUAL(pthread_create(&threads[i], NULL, stress_thread, &args[i]), 0);
    }
    for (int i = 0; i < STRESS_THREADS; i++) {
        CU_ASSERT_EQUAL(pthread_join(threads[i], NULL), 0);
    }

    long total_errors = 0;
    for (int i = 0; i < STRESS_THREADS; i++) {
        total_errors += args[i].errors;
    }
    CU_ASSERT_EQUAL(total_errors, 0);

    CU_ASSERT_EQUAL(rmdir("stress"), 0);
}

// Single-threaded high volume loop over the whole wrapper surface.
void test_stress_serial_loop(void) {
    CU_ASSERT_EQUAL(mkdir("stress_serial", 0755), 0);

    long errors = 0;
    for (int i = 0; i < STRESS_ITERATIONS; i++) {
        stress_worker_cycle("stress_serial", i, &errors);
    }
    CU_ASSERT_EQUAL(errors, 0);

    char path[256];
    for (int i = 0; i < STRESS_ITERATIONS; i++) {
        snprintf(path, sizeof(path), "stress_serial/f%d", i);
        unlink(path);
    }
    CU_ASSERT_EQUAL(rmdir("stress_serial"), 0);
}

// Repeated fork/exec cycles: the DENY and EXEC_REDIR rules must stay
// consistent across processes.
void test_stress_fork_exec(void) {
    int failures = 0;
    for (int i = 0; i < 16; i++) {
        pid_t pid = fork();
        CU_ASSERT_FATAL(pid >= 0);
        if (pid == 0) {
            // Denied exec: must fail with EACCES.
            char *const argv[] = {"denied/prog", NULL};
            char *const envp[] = {NULL};
            execve("denied/prog", argv, envp);
            if (errno != EACCES) {
                _exit(1);
            }
            // Redirected exec: "bin/ls" does not exist, the rule target
            // /bin/false must run and exit with 1.
            char *const argv2[] = {"bin/ls", NULL};
            execve("bin/ls", argv2, envp);
            _exit(2);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 1) {
            failures++;
        }
    }
    CU_ASSERT_EQUAL(failures, 0);
}

int main() {
    CU_pSuite pSuite = NULL;

    if (CUE_SUCCESS != CU_initialize_registry())
        return CU_get_error();

    pSuite = CU_add_suite("Stress Test Suite", setup, teardown);
    if (NULL == pSuite) {
        CU_cleanup_registry();
        return CU_get_error();
    }

    if ((NULL == CU_add_test(pSuite, "Test threaded stress", test_stress_threads)) ||
        (NULL == CU_add_test(pSuite, "Test serial stress loop", test_stress_serial_loop)) ||
        (NULL == CU_add_test(pSuite, "Test fork/exec stress", test_stress_fork_exec))) {
        CU_cleanup_registry();
        return CU_get_error();
    }

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();
    CU_cleanup_registry();
    return CU_get_number_of_failures();
}