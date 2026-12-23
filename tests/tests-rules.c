#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#define _XOPEN_SOURCE 500
#define _LARGEFILE64_SOURCE 1
#define _STAT_VER 3
#define LDFL_CONFIG "rules-config.h"

#include <CUnit/CUnit.h>
#include <CUnit/Basic.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#include "ldfl.c" // Include the library source: the rule engine and the libc wrappers under test.

// Test fixture setup and teardown
static int setup(void) {
    return 0;
}

static int teardown(void) {
    return 0;
}

//
// LDFL_OP_NOOP: the path is passed through unchanged.
//
void test_noop_passthrough(void) {
    // The directory itself does not match the rule pattern, it is created for real.
    CU_ASSERT_EQUAL(mkdir("noop", 0755), 0);

    int fd = open("noop/file.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0) {
        CU_ASSERT_EQUAL(write(fd, "hello noop", 10), 10);
        close(fd);
    }

    // The file really exists on disk with the expected content.
    FILE *f = fopen("noop/file.txt", "r");
    CU_ASSERT_PTR_NOT_NULL_FATAL(f);
    if (f) {
        char   buf[32] = {0};
        size_t n       = fread(buf, 1, sizeof(buf) - 1, f);
        CU_ASSERT_EQUAL(n, 10);
        CU_ASSERT_STRING_EQUAL(buf, "hello noop");
        fclose(f);
    }

    CU_ASSERT_EQUAL(unlink("noop/file.txt"), 0);
    CU_ASSERT_EQUAL(rmdir("noop"), 0);
}

//
// LDFL_OP_DENY: every intercepted call on the path fails with EACCES.
//
void test_deny_open(void) {
    errno  = 0;
    int fd = open("denied/secret.txt", O_RDONLY);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    fd    = open("denied/new.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    // The denied file was never created (any query on it is denied as well).
    CU_ASSERT(access("denied/new.txt", F_OK) != 0);
}

void test_deny_fopen(void) {
    errno   = 0;
    FILE *f = fopen("denied/secret.txt", "r");
    CU_ASSERT_PTR_NULL(f);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    f     = fopen("denied/secret.txt", "w");
    CU_ASSERT_PTR_NULL(f);
    CU_ASSERT_EQUAL(errno, EACCES);
}

void test_deny_stat_access(void) {
    struct stat st;

    errno = 0;
    CU_ASSERT_EQUAL(stat("denied/secret.txt", &st), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    CU_ASSERT_EQUAL(lstat("denied/secret.txt", &st), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    CU_ASSERT_EQUAL(access("denied/secret.txt", F_OK), -1);
    CU_ASSERT_EQUAL(errno, EACCES);
}

void test_deny_unlink_mkdir_rmdir(void) {
    errno = 0;
    CU_ASSERT_EQUAL(unlink("denied/secret.txt"), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    CU_ASSERT_EQUAL(mkdir("denied/subdir", 0755), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    CU_ASSERT_EQUAL(rmdir("denied/subdir"), -1);
    CU_ASSERT_EQUAL(errno, EACCES);
}

void test_deny_rename_link_symlink(void) {
    // A source file on a non-denied path.
    int fd = open("deny_src.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT_FATAL(fd >= 0);
    close(fd);

    // The destination is denied: the rename must fail and the source must survive.
    errno = 0;
    CU_ASSERT_EQUAL(rename("deny_src.txt", "denied/moved.txt"), -1);
    CU_ASSERT_EQUAL(errno, EACCES);
    CU_ASSERT_EQUAL(access("deny_src.txt", F_OK), 0);

    errno = 0;
    CU_ASSERT_EQUAL(link("deny_src.txt", "denied/hardlink.txt"), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    CU_ASSERT_EQUAL(symlink("deny_src.txt", "denied/softlink.txt"), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    CU_ASSERT_EQUAL(unlink("deny_src.txt"), 0);
}

void test_deny_exec(void) {
    pid_t pid = fork();
    CU_ASSERT_FATAL(pid >= 0);
    if (pid == 0) {
        char *const argv[] = {"denied/prog", NULL};
        char *const envp[] = {NULL};
        execve("denied/prog", argv, envp);
        // execve must not return: the DENY rule fails it with EACCES.
        _exit(errno == EACCES ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CU_ASSERT(WIFEXITED(status));
    CU_ASSERT_EQUAL(WEXITSTATUS(status), 0);
}

//
// LDFL_OP_RO: writes fail with EROFS, reads are unaffected.
//
void test_ro_write_denied(void) {
    errno  = 0;
    int fd = open("readonly/file.txt", O_WRONLY | O_CREAT, 0644);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EROFS);

    errno = 0;
    fd    = open("readonly/file.txt", O_RDWR | O_CREAT, 0644);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EROFS);

    errno   = 0;
    FILE *f = fopen("readonly/file.txt", "w");
    CU_ASSERT_PTR_NULL(f);
    CU_ASSERT_EQUAL(errno, EROFS);

    errno = 0;
    CU_ASSERT_EQUAL(unlink("readonly/file.txt"), -1);
    CU_ASSERT_EQUAL(errno, EROFS);

    errno = 0;
    CU_ASSERT_EQUAL(mkdir("readonly/subdir", 0755), -1);
    CU_ASSERT_EQUAL(errno, EROFS);
}

void test_ro_read_allowed(void) {
    // Reads on a RO path are not denied by the rule: the file does not exist,
    // so the real call fails with ENOENT (never with EROFS or EACCES).
    errno  = 0;
    int fd = open("readonly/ghost.txt", O_RDONLY);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, ENOENT);

    struct stat st;
    errno = 0;
    CU_ASSERT_EQUAL(stat("readonly/ghost.txt", &st), -1);
    CU_ASSERT_EQUAL(errno, ENOENT);

    errno   = 0;
    FILE *f = fopen("readonly/ghost.txt", "r");
    CU_ASSERT_PTR_NULL(f);
    CU_ASSERT_EQUAL(errno, ENOENT);
}

//
// LDFL_OP_MEM_OPEN: the call is served by a fresh anonymous memory file.
//
void test_mem_open(void) {
    int fd = open("memopen/empty.txt", O_RDONLY);
    CU_ASSERT_FATAL(fd >= 0);

    struct stat st;
    CU_ASSERT_EQUAL(fstat(fd, &st), 0);
    CU_ASSERT(S_ISREG(st.st_mode));
    CU_ASSERT_EQUAL(st.st_size, 0);

    char buf[32];
    CU_ASSERT_EQUAL(read(fd, buf, sizeof(buf)), 0);

    // The memfd is writable and the content never reaches a disk path.
    CU_ASSERT_EQUAL(write(fd, "in-memory", 9), 9);
    CU_ASSERT_EQUAL(lseek(fd, 0, SEEK_SET), 0);
    char rbuf[32] = {0};
    CU_ASSERT_EQUAL(read(fd, rbuf, sizeof(rbuf) - 1), 9);
    CU_ASSERT_STRING_EQUAL(rbuf, "in-memory");
    close(fd);

    // The original path was never created on disk.
    CU_ASSERT(access("memopen/empty.txt", F_OK) != 0);
}

void test_mem_open_fopen(void) {
    FILE *f = fopen("memopen/empty.txt", "r+");
    CU_ASSERT_PTR_NOT_NULL_FATAL(f);
    CU_ASSERT_EQUAL(fwrite("hello mem", 1, 10, f), 10);
    fclose(f);

    // Each open serves a fresh empty file: no persistence across opens.
    f = fopen("memopen/empty.txt", "r");
    CU_ASSERT_PTR_NOT_NULL(f);
    if (f) {
        CU_ASSERT_EQUAL(fgetc(f), EOF);
        fclose(f);
    }
}

//
// LDFL_OP_MEM_DATA: the call is served by an anonymous memory file
// pre-filled with the rule target blob.
//
void test_mem_data(void) {
    int fd = open("memdata/blob.bin", O_RDONLY);
    CU_ASSERT_FATAL(fd >= 0);

    char    buf[128] = {0};
    ssize_t n        = read(fd, buf, sizeof(buf) - 1);
    CU_ASSERT_EQUAL(n, (ssize_t)(sizeof(ldfl_test_blob) - 1));
    CU_ASSERT_STRING_EQUAL(buf, ldfl_test_blob);
    close(fd);

    CU_ASSERT(access("memdata/blob.bin", F_OK) != 0);
}

void test_mem_data_fopen(void) {
    FILE *f = fopen("memdata/blob.bin", "r");
    CU_ASSERT_PTR_NOT_NULL_FATAL(f);

    char   buf[128] = {0};
    size_t n        = fread(buf, 1, sizeof(buf) - 1, f);
    CU_ASSERT_EQUAL(n, sizeof(ldfl_test_blob) - 1);
    CU_ASSERT_STRING_EQUAL(buf, ldfl_test_blob);
    fclose(f);
}

//
// LDFL_OP_EXEC_REDIR: exec calls run the rule target instead.
//
void test_exec_redir(void) {
    pid_t pid = fork();
    CU_ASSERT_FATAL(pid >= 0);
    if (pid == 0) {
        char *const argv[] = {"bin/ls", NULL};
        char *const envp[] = {NULL};
        // "bin/ls" does not exist: only the redirect to /bin/false can explain
        // the child status below (exit code 1 from /bin/false, not ENOENT).
        execve("bin/ls", argv, envp);
        _exit(2); // execve failed: the redirect did not happen
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CU_ASSERT(WIFEXITED(status));
    CU_ASSERT_EQUAL(WEXITSTATUS(status), 1); // /bin/false
}

//
// LDFL_OP_PERM: permissions are applied on creation (deferred otherwise).
//
void test_perm_on_create(void) {
    // The directory does not match the rule pattern itself: plain creation.
    CU_ASSERT_EQUAL(mkdir("permtest", 0755), 0);

    // Creating a directory under the perm path applies the dir mode.
    CU_ASSERT_EQUAL(mkdir("permtest/subdir", 0755), 0);
    struct stat st;
    CU_ASSERT_EQUAL(stat("permtest/subdir", &st), 0);
    CU_ASSERT_EQUAL(st.st_mode & 0777, 0700);

    // Creating a file under the perm path applies the file mode.
    int fd = open("permtest/file.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT_FATAL(fd >= 0);
    close(fd);
    CU_ASSERT_EQUAL(stat("permtest/file.txt", &st), 0);
    CU_ASSERT_EQUAL(st.st_mode & 0777, 0600);

    // fopen creation goes through the same path.
    FILE *f = fopen("permtest/file2.txt", "w");
    CU_ASSERT_PTR_NOT_NULL_FATAL(f);
    fclose(f);
    CU_ASSERT_EQUAL(stat("permtest/file2.txt", &st), 0);
    CU_ASSERT_EQUAL(st.st_mode & 0777, 0600);

    // Ownership: nobody:nogroup when possible (root), current owner otherwise.
    // Either way the calls above must have succeeded.
    CU_ASSERT_EQUAL(unlink("permtest/file.txt"), 0);
    CU_ASSERT_EQUAL(unlink("permtest/file2.txt"), 0);
    CU_ASSERT_EQUAL(rmdir("permtest/subdir"), 0);
    CU_ASSERT_EQUAL(rmdir("permtest"), 0);
}

void test_perm_ownership_when_root(void) {
    if (geteuid() != 0) {
        // Non-root: chown to another owner is not permitted, the engine logs
        // and skips it. Creation must still succeed and keep the current owner.
        CU_ASSERT_EQUAL(mkdir("permroot", 0755), 0);
        int fd = open("permroot/file.txt", O_CREAT | O_RDWR, 0644);
        CU_ASSERT_FATAL(fd >= 0);
        close(fd);
        struct stat st;
        CU_ASSERT_EQUAL(stat("permroot/file.txt", &st), 0);
        CU_ASSERT_EQUAL(st.st_uid, getuid());
        CU_ASSERT_EQUAL(unlink("permroot/file.txt"), 0);
        CU_ASSERT_EQUAL(rmdir("permroot"), 0);
        return;
    }

    CU_ASSERT_EQUAL(mkdir("permroot", 0755), 0);
    int fd = open("permroot/file.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT_FATAL(fd >= 0);
    close(fd);

    struct stat st;
    CU_ASSERT_EQUAL(stat("permroot/file.txt", &st), 0);
    struct passwd *pw = getpwnam("nobody");
    CU_ASSERT_PTR_NOT_NULL_FATAL(pw);
    if (pw) {
        CU_ASSERT_EQUAL(st.st_uid, pw->pw_uid);
    }
    struct group *gr = getgrnam("nogroup");
    CU_ASSERT_PTR_NOT_NULL(gr);
    if (gr) {
        CU_ASSERT_EQUAL(st.st_gid, gr->gr_gid);
    }

    CU_ASSERT_EQUAL(unlink("permroot/file.txt"), 0);
    CU_ASSERT_EQUAL(rmdir("permroot"), 0);
}

//
// Unmatched paths pass through unchanged (no rule applies).
//
void test_unmatched_passthrough(void) {
    int fd = open("plain_file.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT_FATAL(fd >= 0);
    CU_ASSERT_EQUAL(write(fd, "plain", 5), 5);
    close(fd);

    struct stat st;
    CU_ASSERT_EQUAL(stat("plain_file.txt", &st), 0);
    CU_ASSERT_EQUAL(unlink("plain_file.txt"), 0);
}

static void test_creat_and_at_variants(void) {
    struct stat st;

    /* creat() goes through the rule engine like open() */
    int fd = creat("plain_file.txt", 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0)
        close(fd);
    CU_ASSERT_EQUAL(stat("plain_file.txt", &st), 0);
    CU_ASSERT_EQUAL(unlink("plain_file.txt"), 0);

    errno = 0;
    fd    = creat("denied/creat", 0644);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    fd = creat("memopen/creat_file", 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0)
        close(fd);

    /* *at variants: the engine matches the raw pathname, dirfd is passed through */
    errno = 0;
    CU_ASSERT_EQUAL(openat(AT_FDCWD, "denied/openat", O_RDONLY), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    int dirfd = open(".", O_RDONLY | O_DIRECTORY);
    CU_ASSERT(dirfd >= 0);
    if (dirfd < 0)
        return;

    CU_ASSERT_EQUAL(openat(dirfd, "denied/openat2", O_RDONLY), -1);
    CU_ASSERT_EQUAL(errno, EACCES);
    CU_ASSERT_EQUAL(mkdirat(dirfd, "denied/mkdirat", 0755), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    int fd3 = openat(dirfd, "plain_at_file", O_CREAT | O_RDWR, 0644);
    CU_ASSERT(fd3 >= 0);
    if (fd3 >= 0)
        close(fd3);
    CU_ASSERT_EQUAL(unlinkat(dirfd, "plain_at_file", 0), 0);

    int fd2 = openat(dirfd, "memopen/at_file", O_CREAT | O_RDWR, 0644);
    CU_ASSERT(fd2 >= 0);
    if (fd2 >= 0)
        close(fd2);

    close(dirfd);
}

static void test_path_redirect(void) {
    /* PATH_REDIR rewrites srcdir/file -> dstdir/file through open() */
    mkdir("srcdir", 0755);
    mkdir("dstdir", 0755);
    int fd = open("srcdir/redirected.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CU_ASSERT(fd >= 0);
    if (fd < 0)
        return;
    CU_ASSERT_EQUAL(write(fd, "redirected", 10), 10);
    close(fd);

    /* the file must physically live under dstdir/, not srcdir/.
     * stat() is intercepted and redirected too, so check with a raw syscall. */
    struct stat st;
    CU_ASSERT_EQUAL(stat("dstdir/redirected.txt", &st), 0);
    struct stat st2;
    CU_ASSERT_EQUAL(syscall(SYS_newfstatat, AT_FDCWD, "srcdir/redirected.txt", &st2, 0), -1);
    CU_ASSERT_EQUAL(errno, ENOENT);

    /* reading back through the redirect works too */
    fd = open("srcdir/redirected.txt", O_RDONLY);
    CU_ASSERT(fd >= 0);
    if (fd >= 0) {
        char buf[16] = {0};
        CU_ASSERT_EQUAL(read(fd, buf, sizeof(buf)), 10);
        CU_ASSERT_STRING_EQUAL(buf, "redirected");
        close(fd);
    }

    unlink("dstdir/redirected.txt");
    rmdir("dstdir");
    rmdir("srcdir");
}

static void test_exec_failure_paths(void) {
    /* broken exec rule: the redirect target does not exist, execve fails
     * and the wrapper cleans up before returning -1 */
    pid_t pid = fork();
    CU_ASSERT_FATAL(pid >= 0);
    if (pid == 0) {
        char *const argv[] = {"bin/ghost", NULL};
        char *const envp[] = {NULL};
        execve("bin/ghost", argv, envp);
        _exit(42);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CU_ASSERT(WIFEXITED(status));
    CU_ASSERT_EQUAL(WEXITSTATUS(status), 42);
}

static void test_perm_edge_cases(void) {
    struct stat st;

    /* PERM with missing extra_options: the file is still created, no crash */
    mkdir("permnoopts", 0755);
    CU_ASSERT_EQUAL(mkdir("permnoopts/dir", 0755), 0);
    int fd = open("permnoopts/file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0)
        close(fd);
    CU_ASSERT_EQUAL(stat("permnoopts/dir", &st), 0);
    CU_ASSERT_EQUAL(stat("permnoopts/file", &st), 0);

    /* PERM with malformed extra_options */
    mkdir("permbad", 0755);
    CU_ASSERT_EQUAL(mkdir("permbad/dir", 0755), 0);
    fd = open("permbad/file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0)
        close(fd);
    CU_ASSERT_EQUAL(stat("permbad/dir", &st), 0);
    CU_ASSERT_EQUAL(stat("permbad/file", &st), 0);

    /* PERM with unknown user/group: logged and skipped, file still created */
    mkdir("permunknown", 0755);
    CU_ASSERT_EQUAL(mkdir("permunknown/dir", 0755), 0);
    fd = open("permunknown/file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0)
        close(fd);
    CU_ASSERT_EQUAL(stat("permunknown/dir", &st), 0);
    CU_ASSERT_EQUAL(stat("permunknown/file", &st), 0);

    /* cleanup */
    rmdir("permnoopts/dir");
    unlink("permnoopts/file");
    rmdir("permnoopts");
    rmdir("permbad/dir");
    unlink("permbad/file");
    rmdir("permbad");
    rmdir("permunknown/dir");
    unlink("permunknown/file");
    rmdir("permunknown");
}

static void test_utimes_robust(void) {
    struct stat st;
    int         fd = open("utime_target", O_CREAT | O_WRONLY, 0644);
    CU_ASSERT(fd >= 0);
    if (fd >= 0)
        close(fd);

    /* denied path: utime must fail with EACCES */
    errno = 0;
    CU_ASSERT_EQUAL(utime("denied/utime", NULL), -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    struct timeval tv[2] = {{1000000, 0}, {2000000, 0}};
    CU_ASSERT_EQUAL(utimes("utime_target", tv), 0);
    struct timespec ts[2] = {{1000001, 0}, {2000001, 0}};
    CU_ASSERT_EQUAL(utimensat(AT_FDCWD, "utime_target", ts, 0), 0);
    CU_ASSERT_EQUAL(stat("utime_target", &st), 0);
    CU_ASSERT_EQUAL(unlink("utime_target"), 0);
}

//
// The 64-bit (LFS) wrappers go through the same rule engine as their plain
// counterparts: open64(), fopen64(), openat64().
//
static void test_lfs64_wrappers(void) {
    struct stat st;

    /* DENY branches */
    errno  = 0;
    int fd = open64("denied/lfs_file", O_RDONLY);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno   = 0;
    FILE *f = fopen64("denied/lfs_file", "r");
    CU_ASSERT_PTR_NULL(f);
    CU_ASSERT_EQUAL(errno, EACCES);

    errno = 0;
    fd    = openat64(AT_FDCWD, "denied/lfs_at", O_RDONLY);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EACCES);

    /* MEM_OPEN through open64(): anonymous empty file */
    fd = open64("memopen/lfs_empty", O_RDONLY);
    CU_ASSERT_FATAL(fd >= 0);
    CU_ASSERT_EQUAL(fstat(fd, &st), 0);
    CU_ASSERT(S_ISREG(st.st_mode));
    CU_ASSERT_EQUAL(st.st_size, 0);
    close(fd);

    /* MEM_DATA through fopen64(): the rule blob is served from memory */
    f = fopen64("memdata/lfs_blob", "r");
    CU_ASSERT_PTR_NOT_NULL_FATAL(f);
    char    buf[sizeof(ldfl_test_blob) + 8];
    ssize_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n]    = '\0';
    CU_ASSERT_STRING_EQUAL(buf, ldfl_test_blob);
    fclose(f);

    /* invalid stdio mode on a MEM path: fdopen() fails, the memfd is closed */
    errno = 0;
    f     = fopen64("memdata/lfs_badmode", "q");
    CU_ASSERT_PTR_NULL(f);

    /* passthrough: no rule matches, real file operations */
    fd = open64("plain_file.txt", O_CREAT | O_RDWR, 0644);
    CU_ASSERT_FATAL(fd >= 0);
    CU_ASSERT_EQUAL(write(fd, "lfs", 3), 3);
    close(fd);
    CU_ASSERT_EQUAL(stat("plain_file.txt", &st), 0);
    CU_ASSERT_EQUAL(unlink("plain_file.txt"), 0);
}

//
// PATH_REDIR whose substitution yields an empty path: rule application fails
// and the call is rejected with EINVAL.
//
static void test_bad_path_redir(void) {
    errno  = 0;
    int fd = open("badredir/file.txt", O_RDONLY);
    CU_ASSERT_EQUAL(fd, -1);
    CU_ASSERT_EQUAL(errno, EINVAL);
}

//
// Two rules with the same operation matching the same path: only the first
// match per operation is kept, the second is skipped during rule search.
//
static void test_duplicate_rule_skip(void) {
    int fd = open("memdup/file.txt", O_RDONLY);
    CU_ASSERT_FATAL(fd >= 0);

    struct stat st;
    CU_ASSERT_EQUAL(fstat(fd, &st), 0);
    CU_ASSERT_EQUAL(st.st_size, 0);
    close(fd);
}

int main() {
    CU_pSuite pSuite = NULL;

    if (CUE_SUCCESS != CU_initialize_registry())
        return CU_get_error();

    pSuite = CU_add_suite("Rule operations Test Suite", setup, teardown);
    if (NULL == pSuite) {
        CU_cleanup_registry();
        return CU_get_error();
    }

    if ((NULL == CU_add_test(pSuite, "Test noop passthrough", test_noop_passthrough)) ||
        (NULL == CU_add_test(pSuite, "Test deny open", test_deny_open)) ||
        (NULL == CU_add_test(pSuite, "Test deny fopen", test_deny_fopen)) ||
        (NULL == CU_add_test(pSuite, "Test deny stat/access", test_deny_stat_access)) ||
        (NULL == CU_add_test(pSuite, "Test deny unlink/mkdir/rmdir", test_deny_unlink_mkdir_rmdir)) ||
        (NULL == CU_add_test(pSuite, "Test deny rename/link/symlink", test_deny_rename_link_symlink)) ||
        (NULL == CU_add_test(pSuite, "Test deny exec", test_deny_exec)) ||
        (NULL == CU_add_test(pSuite, "Test RO write denied", test_ro_write_denied)) ||
        (NULL == CU_add_test(pSuite, "Test RO read allowed", test_ro_read_allowed)) ||
        (NULL == CU_add_test(pSuite, "Test mem open", test_mem_open)) ||
        (NULL == CU_add_test(pSuite, "Test mem open fopen", test_mem_open_fopen)) ||
        (NULL == CU_add_test(pSuite, "Test mem data", test_mem_data)) ||
        (NULL == CU_add_test(pSuite, "Test mem data fopen", test_mem_data_fopen)) ||
        (NULL == CU_add_test(pSuite, "Test exec redirect", test_exec_redir)) ||
        (NULL == CU_add_test(pSuite, "Test exec redirect failure", test_exec_failure_paths)) ||
        (NULL == CU_add_test(pSuite, "Test path redirect", test_path_redirect)) ||
        (NULL == CU_add_test(pSuite, "Test creat and *at variants", test_creat_and_at_variants)) ||
        (NULL == CU_add_test(pSuite, "Test perm edge cases", test_perm_edge_cases)) ||
        (NULL == CU_add_test(pSuite, "Test utimes robustness", test_utimes_robust)) ||
        (NULL == CU_add_test(pSuite, "Test LFS64 wrappers", test_lfs64_wrappers)) ||
        (NULL == CU_add_test(pSuite, "Test bad path redirect", test_bad_path_redir)) ||
        (NULL == CU_add_test(pSuite, "Test duplicate rule skip", test_duplicate_rule_skip)) ||
        (NULL == CU_add_test(pSuite, "Test perm on create", test_perm_on_create)) ||
        (NULL == CU_add_test(pSuite, "Test perm ownership", test_perm_ownership_when_root)) ||
        (NULL == CU_add_test(pSuite, "Test unmatched passthrough", test_unmatched_passthrough))) {
        CU_cleanup_registry();
        return CU_get_error();
    }

    CU_basic_set_mode(CU_BRM_VERBOSE);
    CU_basic_run_tests();
    CU_cleanup_registry();
    return CU_get_number_of_failures();
}