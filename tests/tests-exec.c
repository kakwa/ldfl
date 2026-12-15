#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#define _BSD_SOURCE
#define _GNU_SOURCE
#define _XOPEN_SOURCE 700

#include <CUnit/Basic.h>
#include <CUnit/CUnit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>

#include "../lib/ldfl.c"

/* The config path is injected at compile time as an absolute path (see
 * CMakeLists.txt): ctest runs the test binaries from the build tree, so a
 * relative path would not resolve and the config would silently fail to load.
 * Fallback for manual builds run from the source tree. */
#ifndef LDLF_EXEC_TEST_CONFIG
#define LDLF_EXEC_TEST_CONFIG "./tests/exec-config.json"
#endif

/* The mocked exec* family records what it was asked to run, so the wrappers
 * can be asserted on without actually replacing the test process. The path is
 * copied: the wrappers free their reworked path right after the call. */
#define MOCKED_EXEC_PATH_MAX 256
static char mocked_exec_path[MOCKED_EXEC_PATH_MAX];
static int  mocked_exec_calls;

static void reset_exec_mocks(void) {
    mocked_exec_path[0] = '\0';
    mocked_exec_calls   = 0;
}

static void record_exec_path(const char *path) {
    snprintf(mocked_exec_path, sizeof(mocked_exec_path), "%s", path ? path : "(null)");
    mocked_exec_calls++;
}

int mock_execve(const char *pathname, char *const argv[], char *const envp[]) {
    (void)argv;
    (void)envp;
    record_exec_path(pathname);
    return 0;
}
int mock_execl(const char *pathname, const char *arg, ...) {
    (void)arg;
    record_exec_path(pathname);
    return 0;
}
int mock_execlp(const char *file, const char *arg, ...) {
    (void)arg;
    record_exec_path(file);
    return 0;
}
int mock_execv(const char *pathname, char *const argv[]) {
    (void)argv;
    record_exec_path(pathname);
    return 0;
}
int mock_execvp(const char *file, char *const argv[]) {
    (void)argv;
    record_exec_path(file);
    return 0;
}

// Assign mocks to function pointers
void init_mock_exec_functions() {
    ldfl_init();
    real_execve = mock_execve;
    real_execl  = mock_execl;
    real_execlp = mock_execlp;
    real_execv  = mock_execv;
    real_execvp = mock_execvp;
    return;
}

// Test execve function: "/bin/ls" matches the exec_redir rule -> "/bin/true".
void test_execve(void) {
    reset_exec_mocks();
    char *argv[] = {"/bin/ls", NULL};
    char *envp[] = {NULL};
    int   ret    = execve("/bin/ls", argv, envp);
    CU_ASSERT_EQUAL(ret, 0);
    CU_ASSERT_EQUAL(mocked_exec_calls, 1);
    CU_ASSERT_STRING_EQUAL(mocked_exec_path, "/bin/true");
    /* argv[0] is temporarily swapped for the reworked path, then restored */
    CU_ASSERT_STRING_EQUAL(argv[0], "/bin/ls");
}

// "/bin/echo" matches the deny rule: the call must fail with EACCES and the
// real exec must never be reached.
void test_execve_deny(void) {
    reset_exec_mocks();
    char *argv[] = {"/bin/echo", NULL};
    char *envp[] = {NULL};
    errno        = 0;
    int   ret    = execve("/bin/echo", argv, envp);
    CU_ASSERT_EQUAL(ret, -1);
    CU_ASSERT_EQUAL(errno, EACCES);
    CU_ASSERT_EQUAL(mocked_exec_calls, 0);
    CU_ASSERT_EQUAL(mocked_exec_path[0], '\0');
}

// "/bin/true" matches the noop rule: passed through unchanged.
void test_execve_redir(void) {
    reset_exec_mocks();
    char *argv[] = {"/bin/true", NULL};
    char *envp[] = {NULL};
    int   ret    = execve("/bin/true", argv, envp);
    CU_ASSERT_EQUAL(ret, 0);
    CU_ASSERT_EQUAL(mocked_exec_calls, 1);
    CU_ASSERT_STRING_EQUAL(mocked_exec_path, "/bin/true");
}

// Test execl function: "/bin/ls" is redirected to "/bin/true".
void test_execl(void) {
    reset_exec_mocks();
    int ret = execl("/bin/ls", "/bin/ls", NULL);
    CU_ASSERT_EQUAL(ret, 0);
    CU_ASSERT_EQUAL(mocked_exec_calls, 1);
    CU_ASSERT_STRING_EQUAL(mocked_exec_path, "/bin/true");
}

// Test execlp function: "ls" matches no rule, passed through unchanged.
void test_execlp(void) {
    reset_exec_mocks();
    int ret = execlp("ls", "ls", NULL);
    CU_ASSERT_EQUAL(ret, 0);
    CU_ASSERT_EQUAL(mocked_exec_calls, 1);
    CU_ASSERT_STRING_EQUAL(mocked_exec_path, "ls");
}

// Test execv function: "/bin/ls" is redirected to "/bin/true".
void test_execv(void) {
    reset_exec_mocks();
    char *argv[] = {"/bin/ls", NULL};
    int   ret    = execv("/bin/ls", argv);
    CU_ASSERT_EQUAL(ret, 0);
    CU_ASSERT_EQUAL(mocked_exec_calls, 1);
    CU_ASSERT_STRING_EQUAL(mocked_exec_path, "/bin/true");
    CU_ASSERT_STRING_EQUAL(argv[0], "/bin/ls");
}

// Test execvp function: "ls" matches no rule, passed through unchanged.
void test_execvp(void) {
    reset_exec_mocks();
    char *argv[] = {"ls", NULL};
    int   ret    = execvp("ls", argv);
    CU_ASSERT_EQUAL(ret, 0);
    CU_ASSERT_EQUAL(mocked_exec_calls, 1);
    CU_ASSERT_STRING_EQUAL(mocked_exec_path, "ls");
}

int main(void) {
    setenv("LDFL_CONFIG", LDLF_EXEC_TEST_CONFIG, 1);
    CU_initialize_registry();
    init_mock_exec_functions();

    // Add the new test suite
    CU_pSuite pSuite = CU_add_suite("Exec Tests", NULL, NULL);
    CU_add_test(pSuite, "test of execve()", test_execve);
    CU_add_test(pSuite, "test of execve() (deny)", test_execve_deny);
    CU_add_test(pSuite, "test of execve() (noop)", test_execve_redir);
    CU_add_test(pSuite, "test of execl()", test_execl);
    CU_add_test(pSuite, "test of execlp()", test_execlp);
    CU_add_test(pSuite, "test of execv()", test_execv);
    CU_add_test(pSuite, "test of execvp()", test_execvp);

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();
    CU_get_error();
    int ret = CU_get_number_of_failures();
    CU_cleanup_registry();
    return ret;
}