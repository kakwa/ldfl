/** @cond */
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#define _BSD_SOURCE
#define _GNU_SOURCE
#define _XOPEN_SOURCE 700

#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>

#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <assert.h>
#include <sys/stat.h>
#include <dirent.h>
#include <dirent.h>
#include <sys/time.h>
#include <utime.h>

#include <glob.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>
#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#endif

#include <syslog.h>
#ifndef PCRE2_CODE_UNIT_WIDTH
#define PCRE2_CODE_UNIT_WIDTH 8
#endif
#include <pcre2.h>
/** @endcond */

/**
 * @file
 * @brief Structures of interest in ldfl.c
 */

/**
 * @enum ldfl_path_type_t
 * @brief flag
 *
 * This enumeration defines if we should use the absolute path
 * or the unaltered path in the transformation.
 */
typedef enum {
    LDFL_PATH_ORIG = 0,
    LDFL_PATH_ABS  = 1,
} ldfl_path_type_t;

/**
 * @enum ldfl_log_category_t
 * @brief Bitmask flags for specifying logging categories.
 *
 * This enumeration defines flags used to control the logging behavior
 * of the ldfl. Each flag represents a specific category of operations
 * to be logged, and they can be combined using bitwise OR operations.
 */
typedef enum {
    LDFL_LOG_FN_CALL     = 1ULL << 0, /**< Log LibC function calls. */
    LDFL_LOG_FN_CALL_ERR = 1ULL << 1, /**< Log LibC function calls errors */
    LDFL_LOG_RULE_SEARCH = 1ULL << 2, /**< Log rule search operations. */
    LDFL_LOG_RULE_FOUND  = 1ULL << 3, /**< Log rule found operations. */
    LDFL_LOG_RULE_APPLY  = 1ULL << 4, /**< Log rule application operations. */
    LDFL_LOG_INIT        = 1ULL << 5, /**< Log initialization and deinitialization operations. */
    LDFL_LOG_ALL         = ~0ULL      /**< Log all categories. */
} ldfl_log_category_t;

/**
 * @enum ldfl_operation_t
 * @brief enum for the type of operations
 */
typedef enum {
    LDFL_OP_NOOP       = 1ULL << 0, /**< No operation. */
    LDFL_OP_PATH_REDIR = 1ULL << 1, /**< Path redirection. */
    LDFL_OP_EXEC_REDIR = 1ULL << 2, /**< Path redirection for executable. */
    LDFL_OP_MEM_OPEN   = 1ULL << 3, /**< Memory open (empty). */
    LDFL_OP_MEM_DATA   = 1ULL << 4, /**< Memory open (with Content). */
    LDFL_OP_PERM =
        1ULL << 5, /**< Change permissions/ownership, uses extra_option "<USER>|<GROUP>|<FILE_PERM>|<DIR_PERM>". */
    LDFL_OP_DENY = 1ULL << 6, /**< Deny access. */
    LDFL_OP_RO   = 1ULL << 7, /**< Restrict to Read Only access. */
    LDFL_OP_END  = 0ULL,      /**< End marker. */
    LDFL_OP_ALL  = ~0ULL      /**< All ops mask */
} ldfl_operation_t;

#define ldfl_op_index(op) __builtin_ctzll(op)

/**
 * @enum ldfl_rule_action_t
 * @brief Result of applying the matching rules on a libc call.
 *
 * This enumeration describes what the rule engine decided for a given
 * intercepted call. Wrappers use it to decide whether to proceed with the
 * (possibly reworked) pathname, to fail the call with the errno set by the
 * rule engine, or to serve the call from an anonymous memory file.
 */
typedef enum {
    LDFL_RULE_ACT_NONE     = 0,  /**< No rule applied: use the original pathname. */
    LDFL_RULE_ACT_OK       = 1,  /**< A rule applied: proceed normally. */
    LDFL_RULE_ACT_MEM_OPEN = 2,  /**< Serve the call from a new anonymous memory file (empty). */
    LDFL_RULE_ACT_MEM_DATA = 3,  /**< Serve the call from a new anonymous memory file filled with the rule target. */
    LDFL_RULE_ACT_DENY     = -1, /**< Access denied by a DENY/RO rule: errno is set (EACCES/EROFS). */
    LDFL_RULE_ACT_FAIL     = -2, /**< Rule application failed: errno is set. */
} ldfl_rule_action_t;

/**
 * @brief Compatibility mask table for LDFL operations.
 *
 * Indexed by ldfl_op_index(op), this table defines which operations
 * are valid to combine with each LDFL operation.
 */
const uint64_t LDFL_OP_COMPAT_TABLE[] = {
    [ldfl_op_index(LDFL_OP_NOOP)]       = LDFL_OP_ALL, /**< NOOP is compatible with all ops */
    [ldfl_op_index(LDFL_OP_PATH_REDIR)] = LDFL_OP_NOOP | LDFL_OP_DENY | LDFL_OP_RO |
                                          LDFL_OP_PERM, /**< PATH_REDIR can combine with NOOP, DENY, RO, PERM */
    [ldfl_op_index(LDFL_OP_EXEC_REDIR)] = LDFL_OP_NOOP | LDFL_OP_END,  /**< EXEC_REDIR can combine with NOOP, END */
    [ldfl_op_index(LDFL_OP_MEM_OPEN)]   = LDFL_OP_NOOP | LDFL_OP_RO,   /**< MEM_OPEN can combine with NOOP, RO */
    [ldfl_op_index(LDFL_OP_MEM_DATA)]   = LDFL_OP_NOOP | LDFL_OP_RO,   /**< MEM_DATA can combine with NOOP, RO */
    [ldfl_op_index(LDFL_OP_PERM)] = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR, /**< PERM can combine with NOOP, PATH_REDIR */
    [ldfl_op_index(LDFL_OP_DENY)] = LDFL_OP_END,                       /**< DENY is final */
    [ldfl_op_index(LDFL_OP_RO)]   = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR, /**< RO can combine with NOOP, PATH_REDIR */
};

/**
 * @file
 * @brief Defines the structure for a single rule entry.
 */

/**
 * @struct ldfl_rule_t
 * @brief Represents matching + operation rule.
 *
 * This structure defines a rule, including the name, matching pattern,
 * operation type, target resource, and additional options.
 *
 * @note The array of `ldfl_rule_t` structures should be terminated with an entry
 * where `name` is `NULL` and `operation` is `LDFL_OP_END`. This sentinel entry is used
 * to mark the end of the array.
 *
 */
typedef struct {
    const char      *name;           /**< Name of the rule. Only informational */
    const char      *search_pattern; /**< Matching regex on file/dir path. */
    ldfl_operation_t operation;      /**< Operation type. */
    const void      *target;         /**< Replacement regex for the file/dir path. */
    ldfl_path_type_t path_transform; /**< Use the unaltered or transform to absolute path in the matching*/
    bool             final;          /**< Stop searching for other rules if true. Continue if false */
    const char      *extra_options;  /**< Extra options. */
} ldfl_rule_t;

/**
 * @brief Variadic logger function type.
 *
 * This function type is used for logging messages in ldfl.
 * Implement this signature if you want your own logger
 *
 * @param mask Logging category bitmask (see ldfl_log_category_t).
 * @param priority Priority level of the log message.
 * @param fmt Format string for the log message (like sprintf).
 * @param ... Variadic arguments for the format string.
 *
 * @note Default loggers implementing this interface:
 * - `ldfl_dummy_logger`: A no-op logger that discards all messages.
 * - `ldfl_stderr_logger`: Logs messages to standard error (stderr).
 * - `ldfl_syslog_logger`: Logs messages to the system log (syslog).
 */
typedef void (*ldfl_logger_t)(uint64_t mask, int priority, const char *fmt, ...);

/**
 * @struct ldfl_setting_t
 * @brief Represents the general settings.
 *
 */
typedef struct {
    int           log_level; /**< Log level. As define in 'man syslog' (ex: LOG_ERR) */
    ldfl_logger_t logger;    /**< Variadic logger function pointer. */
    uint64_t      log_mask;  /**< Bitmask of log categories enabled. */
} ldfl_setting_t;

/** @cond */
// cond to not include the following code in Doxygen until next endcond

const char *ldfl_operation_to_string(ldfl_operation_t op) {
    switch (op) {
    case LDFL_OP_NOOP:
        return "NOOP";
    case LDFL_OP_PATH_REDIR:
        return "PATH_REDIR";
    case LDFL_OP_EXEC_REDIR:
        return "EXEC_REDIR";
    case LDFL_OP_MEM_OPEN:
        return "MEM_OPEN";
    case LDFL_OP_MEM_DATA:
        return "MEM_DATA";
    case LDFL_OP_PERM:
        return "PERM";
    case LDFL_OP_DENY:
        return "DENY";
    case LDFL_OP_RO:
        return "RO";
    case LDFL_OP_END:
        return "END";
    default:
        return "UNKNOWN";
    }
}

const char *ldfl_log_category_to_string(ldfl_log_category_t category) {
    switch (category) {
    case LDFL_LOG_FN_CALL:
        return "FN_CALL";
    case LDFL_LOG_FN_CALL_ERR:
        return "FN_ERR";
    case LDFL_LOG_RULE_SEARCH:
        return "RULE_SEARCH";
    case LDFL_LOG_RULE_FOUND:
        return "RULE_FOUND";
    case LDFL_LOG_RULE_APPLY:
        return "RULE_APPLY";
    case LDFL_LOG_INIT:
        return "INIT";
    default:
        return "UNKNOWN";
    }
}

// Wrapper struct to store compiled regex
typedef struct {
    const ldfl_rule_t *rule;           // Pointer to the original rule
    pcre2_code        *matching_regex; // Compiled matching regex
} compiled_rule_t;

uint64_t              ldfl_rule_count;
extern ldfl_setting_t ldfl_setting;

// Empty logger
void ldfl_dummy_logger(uint64_t mask, int priority, const char *fmt, ...) {
    return;
}

// log to stderr logger
void ldfl_stderr_logger(uint64_t mask, int priority, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    // Return early if we don't care
    if (priority > ldfl_setting.log_level)
        return;
    if (!(mask & ldfl_setting.log_mask))
        return;

    fprintf(stderr, "LOG_%s ",
            (priority == LOG_EMERG)     ? "EMER:    "
            : (priority == LOG_ALERT)   ? "ALERT:   "
            : (priority == LOG_CRIT)    ? "CRIT:    "
            : (priority == LOG_ERR)     ? "ERR:     "
            : (priority == LOG_WARNING) ? "WARNING: "
            : (priority == LOG_NOTICE)  ? "NOTICE:  "
            : (priority == LOG_INFO)    ? "INFO:    "
                                        : "DEBUG:   ");
    vfprintf(stderr, fmt, args);
    fprintf(stderr, "\n");
    va_end(args);
}

// Syslog logger function
void ldfl_syslog_logger(uint64_t mask, int priority, const char *fmt, ...) {
    // Return early if we don't care
    if (priority > ldfl_setting.log_level)
        return;
    if (!(mask & ldfl_setting.log_mask))
        return;

    // Convert the mask into log category string
    const char *category_str = ldfl_log_category_to_string((ldfl_log_category_t)mask);

    // Build the message with vsnprintf (no stdio locks — safe in forked/locked contexts)
    char  prefix[64];
    int   prefix_len = snprintf(prefix, sizeof(prefix), "LDFL_%s: ", category_str);
    if (prefix_len < 0)
        return;

    va_list args;
    va_start(args, fmt);
    char msgbuf[4096];
    int  msg_len = vsnprintf(msgbuf, sizeof(msgbuf), fmt, args);
    va_end(args);
    if (msg_len < 0)
        return;

    // Combine prefix + message into a single buffer
    size_t total = (size_t)prefix_len + (size_t)msg_len + 1;
    char  *log_message = malloc(total);
    if (!log_message)
        return;
    memcpy(log_message, prefix, (size_t)prefix_len);
    memcpy(log_message + prefix_len, msgbuf, (size_t)msg_len + 1);

    // Open the syslog
    openlog(NULL, LOG_PID, LOG_USER);
    syslog(priority, "%s", log_message);
    // Close immediately, otherwise it can crash the main program
    closelog();

    free(log_message);
}

// Render Nullable array (for logging things like argv or envp)
char *ldfl_render_nullable_array(char *const list[]) {
    if (!list)
        return strdup("[]");

    size_t      total_size    = 3; // For the opening '[', closing ']', and null terminator
    const char *separator     = ", ";
    size_t      separator_len = strlen(separator);

    // Calculate the total size needed for the rendered string
    for (int i = 0; list[i] != NULL; i++) {
        total_size += strlen(list[i]) + 2; // Account for quotes around each item
        if (list[i + 1] != NULL)
            total_size += separator_len;
    }

    // Allocate memory for the final string
    char *result = malloc(total_size);
    if (!result)
        return NULL; // Memory allocation failed

    // Build the string
    char *ptr = result;
    *ptr++    = '['; // Add the opening bracket

    for (int i = 0; list[i] != NULL; i++) {
        if (i > 0) {
            memcpy(ptr, separator, separator_len);
            ptr += separator_len;
        }
        *ptr++     = '"'; // Add opening quote
        size_t len = strlen(list[i]);
        memcpy(ptr, list[i], len);
        ptr += len;
        *ptr++ = '"'; // Add closing quote
    }

    *ptr++ = ']';  // Add the closing bracket
    *ptr   = '\0'; // Null-terminate the string

    return result;
}

// Global var for compiled regexp
compiled_rule_t *ldfl_compiled_rules;

// If static configuration
#ifdef LDFL_CONFIG
#include LDFL_CONFIG
#else
// else json/dynamic configuration
#include "ldfl-config-parser.h"
#endif

#define LDFL_MAX_ARGS 8 // Limit to a maximum of 8 arguments for simplicity

// Generic macro for wrapping variadic calls, limited to 8 arguments and only for NULL terminated list of strings
// FIXME not a fan TBH...
#define ldfl_variadic_str_wrap(target_func, nvarg, ...)                                                                \
    ({                                                                                                                 \
        void   *_arg;                                                                                                  \
        void   *_args[LDFL_MAX_ARGS] = {0};                                                                            \
        int     _arg_count           = 0;                                                                              \
        va_list va_list_name;                                                                                          \
        va_start(va_list_name, nvarg);                                                                                 \
        _arg = va_arg(va_list_name, void *);                                                                           \
                                                                                                                       \
        /* Extract arguments into the array */                                                                         \
        while (_arg != NULL) {                                                                                         \
            _args[_arg_count++] = _arg;                                                                                \
            _arg                = va_arg(va_list_name, void *);                                                        \
        }                                                                                                              \
        va_end(va_list_name);                                                                                          \
                                                                                                                       \
        if (_arg_count > 8)                                                                                            \
            ldfl_setting.logger(LDFL_LOG_FN_CALL, LOG_CRIT, "call '%s', variadic arg count too high: %d (limit: 8)",   \
                                #target_func, _arg_count);                                                             \
        /* Call the target function based on the argument count */                                                     \
        int _ret;                                                                                                      \
        switch (_arg_count) {                                                                                          \
        case 0:                                                                                                        \
            _ret = target_func(__VA_ARGS__, NULL);                                                                     \
            break;                                                                                                     \
        case 1:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], NULL);                                                           \
            break;                                                                                                     \
        case 2:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], _args[1], NULL);                                                 \
            break;                                                                                                     \
        case 3:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], _args[1], _args[2], NULL);                                       \
            break;                                                                                                     \
        case 4:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], _args[1], _args[2], _args[3], NULL);                             \
            break;                                                                                                     \
        case 5:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], _args[1], _args[2], _args[3], _args[4], NULL);                   \
            break;                                                                                                     \
        case 6:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], _args[1], _args[2], _args[3], _args[4], _args[5], NULL);         \
            break;                                                                                                     \
        case 7:                                                                                                        \
            _ret =                                                                                                     \
                target_func(__VA_ARGS__, _args[0], _args[1], _args[2], _args[3], _args[4], _args[5], _args[6], NULL);  \
            break;                                                                                                     \
        case 8:                                                                                                        \
            _ret = target_func(__VA_ARGS__, _args[0], _args[1], _args[2], _args[3], _args[4], _args[5], _args[6],      \
                               _args[7], NULL);                                                                        \
            break;                                                                                                     \
        default:                                                                                                       \
            ldfl_setting.logger(LDFL_LOG_FN_CALL, LOG_CRIT, "call '%s', variadic arg count too high: %d (limit: 8)",   \
                                #target_func, _arg_count);                                                             \
            _ret = -1; /* Too many arguments */                                                                        \
        }                                                                                                              \
        _ret;                                                                                                          \
    })

#define ldfl_variadic_mode_wrap(target_func, ...)                                                                      \
    ({                                                                                                                 \
        int     _ret;                                                                                                  \
        va_list _args;                                                                                                 \
        mode_t  mode = 0;                                                                                              \
        if ((flags & O_CREAT) || (flags & O_TMPFILE)) {                                                                \
            va_start(_args, flags);                                                                                    \
            mode = va_arg(_args, mode_t);                                                                              \
            va_end(_args);                                                                                             \
            _ret = target_func(__VA_ARGS__, mode);                                                                     \
        } else {                                                                                                       \
            _ret = target_func(__VA_ARGS__);                                                                           \
        };                                                                                                             \
        _ret;                                                                                                          \
    })

// Count the number of rules
uint64_t ldfl_get_rule_count() {
    uint64_t i = 0;
    while (ldfl_rule[i].operation != LDFL_OP_END)
        i++;
    return i;
}

// Regex compilation
void ldfl_regex_init() {
    ldfl_rule_count = ldfl_get_rule_count();

    ldfl_compiled_rules = calloc(sizeof(compiled_rule_t), ldfl_rule_count);
    for (int i = 0; i < ldfl_rule_count; i++) {
        ldfl_compiled_rules[i].rule = &ldfl_rule[i];
        if (ldfl_rule[i].search_pattern == NULL) {
            continue;
        }
        pcre2_code *re;
        PCRE2_SPTR  pattern_ptr = (PCRE2_SPTR)ldfl_rule[i].search_pattern;

        // Error handling variables
        int        errornumber;
        PCRE2_SIZE erroroffset;

        // Compile the regular expression
        re = pcre2_compile(pattern_ptr, PCRE2_ZERO_TERMINATED, 0, &errornumber, &erroroffset, NULL);
        if (!re) {
            PCRE2_UCHAR buffer[256];
            pcre2_get_error_message(errornumber, buffer, sizeof(buffer));
            ldfl_setting.logger(LDFL_LOG_INIT, LOG_CRIT, "rule[%s], PCRE2 compilation failed at offset %d: %s\n",
                                ldfl_rule[i].name, (int)erroroffset, buffer);
            assert(re);
        }

        ldfl_compiled_rules[i].matching_regex = re;
    }
}

// Free compiled regex data
void ldfl_regex_free() {
    for (int i = 0; i < ldfl_rule_count; i++) {
        pcre2_code_free(ldfl_compiled_rules[i].matching_regex);
    }
    ldfl_rule_count = 0;
    free(ldfl_compiled_rules);
}

// search the rules which could apply for a given path
bool ldfl_find_matching_rules(const char *call, const char *pathname, const char *abs_pathname, uint64_t op_mask,
                              compiled_rule_t ***return_rules, int *num_rules, pcre2_match_data ***return_pcre_match) {
    if (pathname == NULL) {
        return false;
    }

    // max 64 bits tracked
    compiled_rule_t  *latest_rules[64] = {0};
    pcre2_match_data *latest_match[64] = {0};
    int               count            = 0;

    uint64_t mask = op_mask;

    for (int i = 0; i < ldfl_rule_count; i++) {
        compiled_rule_t *rule      = &ldfl_compiled_rules[i];
        uint64_t         operation = rule->rule->operation;
        const char      *match_path =
            (rule->rule->path_transform == LDFL_PATH_ABS && abs_pathname != NULL) ? abs_pathname : pathname;

        int index = ldfl_op_index(operation);
        if (latest_match[index]) {
            ldfl_setting.logger(LDFL_LOG_RULE_SEARCH, LOG_DEBUG,
                                "rule[name: '%s', operation: '%s']' previous identical operation rule[name: '%s', "
                                "operation: '%s'] already matched "
                                "for call[fn: '%s', path: '%s']",
                                ldfl_rule[i].name, ldfl_operation_to_string(operation), latest_rules[index]->rule->name,
                                ldfl_operation_to_string(latest_rules[index]->rule->operation), call, match_path);
            continue;
        }

        // Filter out rules that don't match the mask or don't have regex
        if (!(operation & mask) || rule->matching_regex == NULL) {
            ldfl_setting.logger(
                LDFL_LOG_RULE_SEARCH, LOG_DEBUG,
                "rule[name: '%s', operation: '%s']', irrelevant operation for call[fn: '%s', path: '%s']",
                ldfl_rule[i].name, ldfl_operation_to_string(operation), call, match_path);
            continue;
        }

        pcre2_match_data *match_data = pcre2_match_data_create_from_pattern(rule->matching_regex, NULL);
        int rc = pcre2_match(rule->matching_regex, (PCRE2_SPTR)match_path, strlen(match_path), 0, 0, match_data, NULL);

        // not matching
        if (rc <= 0) {
            ldfl_setting.logger(LDFL_LOG_RULE_SEARCH, LOG_DEBUG,
                                "rule[name: '%s', operation: '%s']' not matching call[fn: '%s', path: '%s']",
                                ldfl_rule[i].name, ldfl_operation_to_string(operation), call, match_path);
            pcre2_match_data_free(match_data);
            continue;
        }

        // Combine the mask with the operation compatibility mask.
        mask &= LDFL_OP_COMPAT_TABLE[index];

        count++;
        latest_rules[index] = rule;
        latest_match[index] = match_data;

        ldfl_setting.logger(LDFL_LOG_RULE_FOUND, LOG_INFO,
                            "rule[name: '%s', operation: '%s']' selected for call[fn: '%s', path: '%s']",
                            ldfl_rule[i].name, ldfl_operation_to_string(operation), call, match_path);

        // If the operation is "final" or if the mask doesn't allow any meaningfull operation
        // Stop
        if (rule->rule->final || mask == LDFL_OP_NOOP || mask == LDFL_OP_END) {
            break;
        }
    }

    *return_rules      = calloc(sizeof(compiled_rule_t *), count);
    *return_pcre_match = calloc(sizeof(pcre2_match_data *), count);

    // Format the results
    int index = 0;
    for (int i = 0; i < 64; i++) {
        if (latest_rules[i]) {
            (*return_rules)[index]      = latest_rules[i];
            (*return_pcre_match)[index] = latest_match[i];
            index++;
        }
    }

    *num_rules = count;
    return (count > 0);
}

// Forward decl: used by ldfl_dirfd_path() before wrapper pointers are defined.
#ifndef LDLF_UTILS_TESTING
extern ssize_t (*real_readlink)(const char *restrict pathname, char *restrict buf, size_t bufsiz);
#endif

// Resolve a dirfd to a directory path. Returns an allocated string or NULL.
static char *ldfl_dirfd_path(int dirfd) {
    char dir_path[PATH_MAX];

    if (dirfd == AT_FDCWD) {
        if (getcwd(dir_path, sizeof(dir_path)) == NULL) {
            return NULL;
        }
        return strdup(dir_path);
    }

#if defined(__APPLE__)
    char fd_path[PATH_MAX];
    snprintf(fd_path, sizeof(fd_path), "/dev/fd/%d", dirfd);
    ssize_t len = readlink(fd_path, dir_path, sizeof(dir_path) - 1);
    if (len == -1) {
        return NULL;
    }
    dir_path[len] = '\0';
    return strdup(dir_path);
#else
    char fd_path[PATH_MAX];
    sprintf(fd_path, "/proc/self/fd/%d", dirfd);
    // Use the real readlink to avoid re-entering rule evaluation (and to work even
    // when /proc is denied by rules).
#ifdef LDLF_UTILS_TESTING
    ssize_t len = readlink(fd_path, dir_path, sizeof(dir_path) - 1);
#else
    ssize_t len = real_readlink ? real_readlink(fd_path, dir_path, sizeof(dir_path) - 1)
                                : readlink(fd_path, dir_path, sizeof(dir_path) - 1);
#endif
    if (len == -1) {
        return NULL;
    }
    dir_path[len] = '\0';
    return strdup(dir_path);
#endif
}

// Lexically absolutize a pathname relative to dirfd (no realpath/symlink resolution).
// This works even when the target does not exist, which is required for matching
// creation/unlink operations. Returns an allocated string or NULL.
static char *ldfl_abspath(int dirfd, const char *pathname) {
    if (!pathname) {
        errno = EINVAL;
        return NULL;
    }
    if (pathname[0] == '/') {
        return strdup(pathname);
    }

    char *dir_path = ldfl_dirfd_path(dirfd);
    if (!dir_path) {
        return NULL;
    }

    size_t needed = strlen(dir_path) + 1 + strlen(pathname) + 1;
    char  *combined = malloc(needed);
    if (!combined) {
        free(dir_path);
        return NULL;
    }
    snprintf(combined, needed, "%s/%s", dir_path, pathname);
    free(dir_path);
    return combined;
}

// Convert to absolute path
char *ldfl_fullpath(int dirfd, const char *pathname) {
    char *resolved_path = NULL;

    if (!pathname) {
        errno = EINVAL; // Invalid argument
        return NULL;
    }

    if (pathname[0] == '/') {
        // Absolute path
        resolved_path = realpath(pathname, NULL);
    } else {
        char *combined_path = ldfl_abspath(dirfd, pathname);
        if (!combined_path) {
            return NULL;
        }

        resolved_path = realpath(combined_path, NULL);
        if (!resolved_path) {
            // Fall back to the lexical absolute path when the target does not exist yet.
            // Keep real errors (e.g. ENAMETOOLONG, EACCES) as failures.
            int saved_errno = errno;
            if (saved_errno == ENOENT || saved_errno == ENOTDIR) {
                resolved_path = combined_path;
                combined_path = NULL;
            } else {
                errno = saved_errno;
            }
        }
        free(combined_path);
    }

    if (!resolved_path) {
        int saved_errno = errno;
        perror("realpath");
        errno = saved_errno; // perror must not clobber the errno we propagate
    }

    return resolved_path;
}

// Helper function for path substitution
static char *ldfl_substitute_path(pcre2_code *regex, pcre2_match_data *match_data, const char *pathname,
                                  const char *target) {
    char *new_pathname = calloc(sizeof(char), PATH_MAX);
    if (!new_pathname) {
        return NULL;
    }

    PCRE2_SIZE replacement_len = PATH_MAX;
    int        rc = pcre2_substitute(regex, (PCRE2_SPTR)pathname, PCRE2_ZERO_TERMINATED, 0,
                                     PCRE2_SUBSTITUTE_GLOBAL | PCRE2_SUBSTITUTE_UNSET_EMPTY | PCRE2_SUBSTITUTE_EXTENDED,
                                     match_data, NULL, (PCRE2_SPTR)target, PCRE2_ZERO_TERMINATED, (PCRE2_UCHAR *)new_pathname,
                                     &replacement_len);

    if (rc < 0 || replacement_len <= 0) {
        free(new_pathname);
        return NULL;
    }

    return new_pathname;
}

#ifndef LDLF_UTILS_TESTING
// Forward declarations of the real libc pointers used by the rule helpers below.
// The remaining real_* pointers are declared with the other wrappers (after the rule engine).
int (*real_chmod)(const char *pathname, mode_t mode);
int (*real_chown)(const char *pathname, uid_t owner, gid_t group);
// The rule helpers must use the real libc calls: calling the intercepted wrappers
// below would re-enter the rule engine (e.g. stat() on a PERM path re-applies the rule).
int (*real_stat)(const char *pathname, struct stat *statbuf);

// Create an anonymous memory file for the LDFL_OP_MEM_OPEN/LDFL_OP_MEM_DATA rules.
// LDFL_OP_MEM_OPEN yields an empty file, LDFL_OP_MEM_DATA pre-fills it with the rule target blob.
// Returns the new file descriptor or -1 (errno set).
static int ldfl_memfd_open(const ldfl_rule_t *rule) {
    int fd = -1;

#if defined(__linux__) && defined(SYS_memfd_create)
    // memfd_create() is not declared by every libc header set: use the raw syscall.
    fd = (int)syscall(SYS_memfd_create, "ldfl", MFD_CLOEXEC);
#endif
    if (fd < 0) {
        // Fallback for platforms without memfd_create(): create an unlinked temporary file.
        char tmpl[] = "/tmp/ldfl_memfd_XXXXXX";
        fd          = mkstemp(tmpl);
        if (fd == -1) {
            return -1;
        }
        unlink(tmpl);
    }

    if (rule && rule->operation == LDFL_OP_MEM_DATA && rule->target) {
        const char *blob = (const char *)rule->target;
        size_t      len  = strlen(blob);
        if (len > 0) {
            ssize_t written = write(fd, blob, len);
            if (written != (ssize_t)len) {
                int saved_errno = errno;
                close(fd);
                errno = saved_errno;
                return -1;
            }
        }
        if (lseek(fd, 0, SEEK_SET) == (off_t)-1) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
    }

    return fd;
}

// Apply the LDFL_OP_PERM rule on an existing path.
// extra_options format: "<user>:<group>|<dir_mode>|<file_mode>" (octal modes, empty fields are ignored).
// Ownership changes use real_chown() with (uid_t)-1/(gid_t)-1 to keep the current value.
static void ldfl_apply_perm(const ldfl_rule_t *rule, const char *path) {
    if (!rule->extra_options || !path) {
        ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING,
                            "LDFL_OP_PERM rule [%s] has no extra_options, nothing to apply on '%s'", rule->name,
                            path ? path : "(null)");
        return;
    }

    char options[256];
    snprintf(options, sizeof(options), "%s", rule->extra_options);

    // Split "<user>:<group>|<dir_mode>|<file_mode>"
    char *saveptr   = NULL;
    char *usergrp   = strtok_r(options, "|", &saveptr);
    char *dir_mode  = strtok_r(NULL, "|", &saveptr);
    char *file_mode = strtok_r(NULL, "|", &saveptr);
    if (!usergrp) {
        ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING, "LDFL_OP_PERM rule [%s] has malformed extra_options '%s'",
                            rule->name, rule->extra_options);
        return;
    }

    uid_t uid = (uid_t)-1;
    gid_t gid = (gid_t)-1;

    char *user  = strtok_r(usergrp, ":", &saveptr);
    char *group = strtok_r(NULL, ":", &saveptr);
    if (user && *user) {
        struct passwd *pw = getpwnam(user);
        if (pw) {
            uid = pw->pw_uid;
        } else {
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING,
                                "LDFL_OP_PERM rule [%s]: unknown user '%s', keeping current owner", rule->name, user);
        }
    }
    if (group && *group) {
        struct group *gr = getgrnam(group);
        if (gr) {
            gid = gr->gr_gid;
        } else {
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING,
                                "LDFL_OP_PERM rule [%s]: unknown group '%s', keeping current group", rule->name, group);
        }
    }

    struct stat st;
    if (real_stat(path, &st) != 0) {
        // Path does not exist (yet): creation wrappers re-apply the permission once the file is created.
        ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_DEBUG,
                            "LDFL_OP_PERM rule [%s]: path '%s' not accessible, deferred until creation", rule->name,
                            path);
        return;
    }

    mode_t target_mode = 0;
    if (S_ISDIR(st.st_mode) && dir_mode && *dir_mode) {
        target_mode = (mode_t)strtol(dir_mode, NULL, 8);
    } else if (!S_ISDIR(st.st_mode) && file_mode && *file_mode) {
        target_mode = (mode_t)strtol(file_mode, NULL, 8);
    }

    if (uid != (uid_t)-1 || gid != (gid_t)-1) {
        if (real_chown(path, uid, gid) != 0) {
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING,
                                "LDFL_OP_PERM rule [%s]: chown('%s', %d, %d) failed: %s", rule->name, path, (int)uid,
                                (int)gid, strerror(errno));
        }
    }
    if (target_mode != 0 && real_chmod(path, target_mode) != 0) {
        ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING, "LDFL_OP_PERM rule [%s]: chmod('%s', %o) failed: %s",
                            rule->name, path, target_mode, strerror(errno));
    }

    ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_INFO,
                        "LDFL_OP_PERM Rule [%s] applied on '%s' (owner=%d, group=%d, "
                        "mode=%o)",
                        rule->name, path, (int)uid, (int)gid, target_mode);
}
#endif

// Apply the matching operations
//
// On entry:
//  - pathname_in: the (original) pathname of the intercepted call
//  - write_intent: true when the call would modify the target (write flags, mutating libc calls)
//  - mem_fd: optional output, receives the anonymous memory file descriptor for MEM_OPEN/MEM_DATA rules
//            (when NULL, the memory file is closed immediately: fd-less wrappers degrade MEM rules to passthrough)
//  - pathname_out: receives the reworked pathname (caller must free()) or NULL when the call must fail
//  - action: receives the LDFL_RULE_ACT_* decision of the rule engine
//
// Returns the last applied rule (valid for the process lifetime) or NULL when no rule applied.
const ldfl_rule_t *ldfl_apply_rules(compiled_rule_t **rules, int num_rules, pcre2_match_data **match_group,
                                    const char *pathname_in, const char *abs_pathname, bool write_intent,
                                    char **pathname_out, int *mem_fd, ldfl_rule_action_t *action) {
    *action       = LDFL_RULE_ACT_NONE;
    *pathname_out = NULL;
    if (mem_fd) {
        *mem_fd = -1;
    }

    if (pathname_in == NULL) {
        *pathname_out = calloc(sizeof(char), 1);
        return NULL;
    }
    if (num_rules <= 0) {
        ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_DEBUG, "No Rule to apply on path '%s', returning the same path",
                            pathname_in);

        *pathname_out = calloc(sizeof(char), strlen(pathname_in) + 1);
        stpcpy(*pathname_out, pathname_in);
        return NULL;
    }

    const ldfl_rule_t *applied_rule = NULL;
    char              *new_pathname;
    for (int i = 0; i < num_rules; i++) {
        const ldfl_rule_t *rule = rules[i]->rule;
        const char *match_path =
            (rule->path_transform == LDFL_PATH_ABS && abs_pathname != NULL) ? abs_pathname : pathname_in;
        switch (rule->operation) {
        case LDFL_OP_NOOP:
            if (*pathname_out == NULL) {
                *pathname_out = calloc(sizeof(char), strlen(pathname_in) + 1);
                stpcpy(*pathname_out, pathname_in);
            }
            *action      = LDFL_RULE_ACT_OK;
            applied_rule = rule;
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_DEBUG, "LDFL_OP_NOOP Rule [%s] applied on '%s'", rule->name,
                                match_path);
            break;
        case LDFL_OP_PATH_REDIR:
        case LDFL_OP_EXEC_REDIR:
            new_pathname = ldfl_substitute_path(rules[i]->matching_regex, match_group[i], match_path, rule->target);
            if (!new_pathname) {
                ldfl_setting.logger(
                    LDFL_LOG_RULE_APPLY, LOG_WARNING, "Replacement in %s path failed for rule '%s' on path '%s'",
                    rule->operation == LDFL_OP_EXEC_REDIR ? "executable" : "path", rule->name, match_path);
                if (mem_fd && *mem_fd >= 0) {
                    close(*mem_fd);
                    *mem_fd = -1;
                }
                *pathname_out = NULL;
                *action       = LDFL_RULE_ACT_FAIL;
                if (errno == 0) {
                    errno = EINVAL;
                }
                return applied_rule;
            }
            *pathname_out = new_pathname;
            *action       = LDFL_RULE_ACT_OK;
            applied_rule  = rule;

            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_DEBUG,
                                "LDFL_OP_%s Rule [%s] applied, path '%s' rewritten to '%s'",
                                rule->operation == LDFL_OP_EXEC_REDIR ? "EXEC_REDIR" : "PATH_REDIR", rule->name,
                                match_path, *pathname_out);
            break;
        case LDFL_OP_MEM_OPEN:
        case LDFL_OP_MEM_DATA: {
#ifndef LDLF_UTILS_TESTING
            int fd = ldfl_memfd_open(rule);
            if (fd < 0) {
                ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_CRIT, "Failed to create memory file for rule '%s': %s",
                                    rule->name, strerror(errno));
                *pathname_out = NULL;
                *action       = LDFL_RULE_ACT_FAIL;
                return applied_rule;
            }
            if (mem_fd) {
                *mem_fd = fd;
            } else {
                // fd-less wrapper: MEM rules degrade to a passthrough on the original path.
                close(fd);
            }
#endif
            if (*pathname_out == NULL) {
                *pathname_out = calloc(sizeof(char), strlen(pathname_in) + 1);
                stpcpy(*pathname_out, pathname_in);
            }
            *action      = rule->operation == LDFL_OP_MEM_OPEN ? LDFL_RULE_ACT_MEM_OPEN : LDFL_RULE_ACT_MEM_DATA;
            applied_rule = rule;
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_INFO,
                                "LDFL_OP_%s Rule [%s] applied, serving '%s' from anonymous memory",
                                rule->operation == LDFL_OP_MEM_OPEN ? "MEM_OPEN" : "MEM_DATA", rule->name, pathname_in);
            break;
        }
        case LDFL_OP_PERM: {
#ifndef LDLF_UTILS_TESTING
            const char *perm_path = (*pathname_out != NULL) ? *pathname_out : pathname_in;
            ldfl_apply_perm(rule, perm_path);
#endif
            if (*pathname_out == NULL) {
                *pathname_out = calloc(sizeof(char), strlen(pathname_in) + 1);
                stpcpy(*pathname_out, pathname_in);
            }
            *action      = LDFL_RULE_ACT_OK;
            applied_rule = rule;
            break;
        }
        case LDFL_OP_DENY:
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_INFO, "LDFL_OP_DENY Rule [%s] applied, denying access on '%s'",
                                rule->name, pathname_in);
            if (mem_fd && *mem_fd >= 0) {
                close(*mem_fd);
                *mem_fd = -1;
            }
            errno         = EACCES;
            *pathname_out = NULL;
            *action       = LDFL_RULE_ACT_DENY;
            return rule;
        case LDFL_OP_RO:
            if (write_intent) {
                ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_INFO,
                                    "LDFL_OP_RO Rule [%s] applied, write access to '%s' denied", rule->name,
                                    pathname_in);
                if (mem_fd && *mem_fd >= 0) {
                    close(*mem_fd);
                    *mem_fd = -1;
                }
                errno         = EROFS;
                *pathname_out = NULL;
                *action       = LDFL_RULE_ACT_DENY;
                return rule;
            }
            if (*pathname_out == NULL) {
                *pathname_out = calloc(sizeof(char), strlen(pathname_in) + 1);
                stpcpy(*pathname_out, pathname_in);
            }
            *action      = LDFL_RULE_ACT_OK;
            applied_rule = rule;
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_DEBUG,
                                "LDFL_OP_RO Rule [%s] applied, read-only access granted on '%s'", rule->name,
                                pathname_in);
            break;
        default:
            ldfl_setting.logger(LDFL_LOG_RULE_APPLY, LOG_WARNING, "Unknown operation %d not yet handle",
                                rule->operation);
            if (mem_fd && *mem_fd >= 0) {
                close(*mem_fd);
                *mem_fd = -1;
            }
            *pathname_out = NULL;
            *action       = LDFL_RULE_ACT_FAIL;
            if (errno == 0) {
                errno = EINVAL;
            }
            return applied_rule;
        }
    }

    return applied_rule;
}

// Macro used for testing
// this permits to test the utils function without enabling the libc wrappers.
#ifndef LDLF_UTILS_TESTING

#define REAL(f)                                                                                                        \
    real_##f = dlsym(RTLD_NEXT, #f);                                                                                   \
    assert(real_##f != NULL)

#define RINIT                                                                                                          \
    if (!ldfl_initialized && !ldfl_in_init) {                                                                          \
        ldfl_setting.logger(LDFL_LOG_INIT, LOG_DEBUG, "ldld init did not run, re-init");                               \
        ldfl_init();                                                                                                   \
    };

// Flag to check if ldfl is properly initialized
// FIXME concurrency issue, add some locking when doing the init
bool ldfl_initialized;
bool ldfl_in_init;

// libc functions doing the real job
FILE *(*real_fopen)(const char *restrict pathname, const char *restrict mode);
FILE *(*real_fopen64)(const char *restrict pathname, const char *restrict mode);
FILE *(*real_freopen)(const char *restrict pathname, const char *restrict mode, FILE *restrict stream);
int (*real_creat)(const char *pathname, mode_t mode);
int (*real_open)(const char *pathname, int flags, ... /* mode_t mode */);
int (*real_open64)(const char *pathname, int flags, ... /* mode_t mode */);
int (*real_openat)(int dirfd, const char *pathname, int flags, ... /* mode_t mode */);
int (*real_openat64)(int dirfd, const char *pathname, int flags, ... /* mode_t mode */);
int (*real_rename)(const char *oldpath, const char *newpath);
int (*real_renameat2)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags);
int (*real_renameat)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath);
int (*real_unlink)(const char *pathname);
int (*real_unlinkat)(int dirfd, const char *pathname, int flags);
int (*real_utime)(const char *filename, const struct utimbuf *times);
int (*real_utimes)(const char *filename, const struct timeval times[2]);
int (*real_utimensat)(int dirfd, const char *pathname, const struct timespec times[2], int flags);
int (*real_access)(const char *pathname, int mode);
int (*real_faccessat)(int dirfd, const char *pathname, int mode, int flags);
int (*real_stat)(const char *pathname, struct stat *statbuf);
int (*real_lstat)(const char *pathname, struct stat *statbuf);
int (*real_fstatat)(int dirfd, const char *pathname, struct stat *statbuf, int flags);
int (*real_lstat)(const char *restrict pathname, struct stat *restrict statbuf);
int (*real_statx)(int dirfd, const char *restrict pathname, int flags, unsigned int mask,
                  struct statx *restrict statxbuf);
int (*real___xstat)(int version, const char *pathname, struct stat *statbuf);
int (*real___xstat64)(int version, const char *pathname, struct stat *statbuf);
int (*real___lxstat)(int version, const char *pathname, struct stat *statbuf);
int (*real___fxstatat)(int version, int dirfd, const char *pathname, struct stat *statbuf, int flags);
int (*real_execve)(const char *pathname, char *const argv[], char *const envp[]);
int (*real_execl)(const char *pathname, const char *arg, ...);
int (*real_execlp)(const char *file, const char *arg, ...);
int (*real_execv)(const char *pathname, char *const argv[]);
int (*real_execvp)(const char *file, char *const argv[]);
int (*real_glob)(const char *pattern, int flags, int (*errfunc)(const char *, int), glob_t *pglob);
ssize_t (*real_readlink)(const char *restrict pathname, char *restrict buf, size_t bufsiz);
ssize_t (*real_readlinkat)(int dirfd, const char *restrict pathname, char *restrict buf, size_t bufsiz);
DIR *(*real_opendir)(const char *name);
int (*real_mkdir)(const char *pathname, mode_t mode);
int (*real_mkdirat)(int dirfd, const char *pathname, mode_t mode);
int (*real_rmdir)(const char *pathname);
int (*real_chdir)(const char *pathname);
int (*real_symlink)(const char *target, const char *linkpathname);
int (*real_symlinkat)(const char *target, int newdirfd, const char *linkpathname);
int (*real_link)(const char *oldpath, const char *newpath);
int (*real_linkat)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags);
int (*real_fchmodat)(int dirfd, const char *pathname, mode_t mode, int flags);
int (*real_lchown)(const char *pathname, uid_t owner, gid_t group);
int (*real_truncate)(const char *pathname, off_t length);
int (*real_mkfifo)(const char *pathname, mode_t mode);
int (*real_mkfifoat)(int dirfd, const char *pathname, mode_t mode);
int (*real_mknod)(const char *pathname, mode_t mode, dev_t dev);
int (*real_mknodat)(int dirfd, const char *pathname, mode_t mode, dev_t dev);

// DIR *(*real_fdopendir)(int fd);
// int (*real_fchdir)(int fd);
// int (*real_fchmod)(int fd, mode_t mode);
// int (*real_futimes)(int fd, const struct timeval times[2]);
// int (*real_futimens)(int fd, const struct timespec times[2]);
// int (*real_ftruncate)(int fd, off_t length);
// int (*real_fstat)(int fd, struct stat *statbuf);
// int (*real___fxstat)(int version, int fd, struct stat *statbuf);
// int (*real_fchmod)(int fd, mode_t mode);
// char *(*real_getcwd)(char *buf, size_t size);
// off_t (*real_lseek)(int fd, off_t offset, int whence);

#if defined(__APPLE__)
int (*real_renamex_np)(const char *oldpath, const char *newpath, int flags);
int (*real_renameatx_np)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags);
#endif

// init function
// dlsym the real libc functions & compile the matching regex
// FIXME concurrency issue
static void __attribute__((constructor(101))) ldfl_init() {
    ldfl_in_init = true;

    REAL(fopen);
    REAL(fopen64);
    REAL(freopen);
    REAL(creat);
    REAL(open);
    REAL(open64);
    REAL(openat);
    REAL(openat64);
    REAL(rename);
    REAL(renameat2);
    REAL(renameat);
    REAL(unlink);
    REAL(unlinkat);
    REAL(utime);
    REAL(utimes);
    REAL(utimensat);
    REAL(access);
    REAL(faccessat);
    REAL(stat);
    REAL(lstat);
    REAL(fstatat);
    REAL(lstat);
    REAL(statx);
    REAL(__xstat);
    REAL(__xstat64);
    REAL(__lxstat);
    REAL(__fxstatat);
    REAL(execve);
    REAL(execl);
    REAL(execlp);
    REAL(execv);
    REAL(execvp);
    REAL(glob);
    REAL(readlink);
    REAL(readlinkat);
    REAL(opendir);
    REAL(mkdir);
    REAL(mkdirat);
    REAL(rmdir);
    REAL(chdir);
    REAL(symlink);
    REAL(symlinkat);
    REAL(link);
    REAL(linkat);
    REAL(chmod);
    REAL(fchmodat);
    REAL(chown);
    REAL(lchown);
    REAL(truncate);
    REAL(mkfifo);
    REAL(mkfifoat);
    REAL(mknod);
    REAL(mknodat);
#if defined(__APPLE__)
    REAL(renamex_np);
    REAL(renameatx_np);
#endif

#ifndef LDFL_CONFIG
    ldfl_regex_free();
    const char *config_path = getenv("LDFL_CONFIG");
    if (config_path == NULL)
        ldfl_setting.logger(LDFL_LOG_INIT, LOG_WARNING, "LDFL_CONFIG environment variable is not set");
    if (config_path != NULL && ldfl_parse_json_config(config_path))
        ldfl_setting.logger(LDFL_LOG_INIT, LOG_WARNING, "Failed to load JSON config '%s'", config_path);
    ldfl_setting.logger(LDFL_LOG_INIT, LOG_DEBUG, "ldfl init called");
    ldfl_regex_init();
    if (ldfl_rule != default_default)
        ldfl_initialized = true;
#else
    ldfl_setting.logger(LDFL_LOG_INIT, LOG_DEBUG, "ldfl init called");
    ldfl_regex_init();
    ldfl_initialized = true;
#endif

    ldfl_in_init = false;
    ldfl_setting.logger(LDFL_LOG_INIT, LOG_DEBUG, "initialized");
}

#define LDFL_LOG_ERR(expr, fmt, ...)                                                                                   \
    if (!(expr)) {                                                                                                     \
        ldfl_setting.logger(LDFL_LOG_FN_CALL_ERR, LOG_ERR, fmt, ##__VA_ARGS__);                                        \
    }

#define LDFL_LOG_CALL(...) ldfl_setting.logger(LDFL_LOG_FN_CALL, LOG_DEBUG, ##__VA_ARGS__)

char *apply_rules(const char *func_name, const char *pathname, const char *abs_pathname, uint64_t op_mask, bool write_intent,
                  ldfl_rule_action_t *action, int *mem_fd, const ldfl_rule_t **applied_rule) {
    char              *reworked_path     = NULL;
    compiled_rule_t  **return_rules      = NULL;
    pcre2_match_data **return_pcre_match = NULL;
    int                num_rules         = 0;
    ldfl_find_matching_rules(func_name, pathname, abs_pathname, op_mask, &return_rules, &num_rules, &return_pcre_match);
    const ldfl_rule_t *applied = ldfl_apply_rules(return_rules, num_rules, return_pcre_match, pathname, abs_pathname, write_intent,
                                                  &reworked_path, mem_fd, action);
    for (int i = 0; i < num_rules; i++) {
        pcre2_match_data_free(return_pcre_match[i]);
    }
    free(return_rules);
    free(return_pcre_match);
    if (applied_rule) {
        *applied_rule = applied;
    }
    return reworked_path;
}

// Compute the write intent of an open() family call from its flags.
static bool ldfl_flags_write_intent(int flags) {
    return (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0;
}

// Compute the write intent of a fopen() family call from its mode string.
static bool ldfl_mode_write_intent(const char *mode) {
    if (mode == NULL) {
        return false;
    }
    return strchr(mode, 'w') != NULL || strchr(mode, 'a') != NULL || strchr(mode, '+') != NULL;
}

// Apply the rules on a single pathname for wrappers that do not deal with file descriptors.
// MEM_OPEN/MEM_DATA actions degrade to a passthrough (the original path is used).
// Returns the reworked pathname (caller must free()) or NULL when the call must fail (errno is set).
static char *apply_rules_fdless(const char *func_name, const char *pathname, uint64_t op_mask, bool write_intent) {
    ldfl_rule_action_t action = LDFL_RULE_ACT_NONE;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *path   = apply_rules(func_name, pathname, match_abs, op_mask, write_intent, &action, NULL, NULL);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        int saved_errno = errno;
        free(path);
        errno = saved_errno != 0 ? saved_errno : EACCES;
        return NULL;
    }
    return path;
}

// Same as apply_rules_fdless but resolves the pathname relative to dirfd first (for *at() calls).
static char *apply_rules_fdless_at(const char *func_name, int dirfd, const char *pathname, uint64_t op_mask, bool write_intent) {
    ldfl_rule_action_t action = LDFL_RULE_ACT_NONE;
    char              *abs_path = ldfl_abspath(dirfd, pathname);
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *path   = apply_rules(func_name, pathname, match_abs, op_mask, write_intent, &action, NULL, NULL);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        int saved_errno = errno;
        free(path);
        errno = saved_errno != 0 ? saved_errno : EACCES;
        return NULL;
    }
    return path;
}

// True when the applied rule is a PERM rule: creation wrappers re-apply the permissions
// once the file/directory actually exists (the rule engine defers them otherwise).
static bool ldfl_rule_is_perm(const ldfl_rule_t *rule) {
    return rule != NULL && rule->operation == LDFL_OP_PERM;
}

// de-init function
// free compiled regexp
static void __attribute__((destructor(101))) ldfl_dinit() {
    ldfl_setting.logger(LDFL_LOG_INIT, LOG_DEBUG, "ldfl dinit called");
    ldfl_regex_free();
#ifndef LDFL_CONFIG
    ldfl_free_json_config();
#endif
    ldfl_setting.logger(LDFL_LOG_INIT, LOG_DEBUG, "freed");
}

FILE *fopen(const char *restrict pathname, const char *restrict mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("fopen called: pathname=%s, mode=%s", pathname, mode);

    ldfl_rule_action_t action       = LDFL_RULE_ACT_NONE;
    int                mem_fd       = -1;
    const ldfl_rule_t *applied_rule = NULL;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path =
        apply_rules("fopen", pathname, match_abs, op_mask, ldfl_mode_write_intent(mode), &action, &mem_fd, &applied_rule);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return NULL;
    }

    FILE *ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = fdopen(mem_fd, mode);
        if (ret == NULL) {
            close(mem_fd);
        }
    } else {
        ret = real_fopen(reworked_path, mode);
        if (ret != NULL && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret, "real_fopen failed: pathname=%s, mode=%s, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

FILE *fopen64(const char *pathname, const char *mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("fopen64 called: pathname=%s, mode=%s", pathname, mode);

    ldfl_rule_action_t action       = LDFL_RULE_ACT_NONE;
    int                mem_fd       = -1;
    const ldfl_rule_t *applied_rule = NULL;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path =
        apply_rules("fopen64", pathname, match_abs, op_mask, ldfl_mode_write_intent(mode), &action, &mem_fd, &applied_rule);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return NULL;
    }

    FILE *ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = fdopen(mem_fd, mode);
        if (ret == NULL) {
            close(mem_fd);
        }
    } else {
        ret = real_fopen64(reworked_path, mode);
        if (ret != NULL && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret, "real_fopen64 failed: pathname=%s, mode=%s, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;
    va_list args;
    va_start(args, flags);

    LDFL_LOG_CALL("openat called: dirfd=%d, pathname=%s, flags=%d, mode=%o", dirfd, pathname, flags,
                  va_arg(args, mode_t));

    ldfl_rule_action_t action       = LDFL_RULE_ACT_NONE;
    int                mem_fd       = -1;
    const ldfl_rule_t *applied_rule = NULL;
    char              *abs_path = ldfl_abspath(dirfd, pathname);
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path =
        apply_rules("openat", pathname, match_abs, op_mask, ldfl_flags_write_intent(flags), &action, &mem_fd, &applied_rule);
    free(abs_path);
    va_end(args);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }

    int ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = mem_fd;
    } else {
        ret = ldfl_variadic_mode_wrap(real_openat, dirfd, reworked_path, flags);
        if (ret >= 0 && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret, "real_openat failed: dirfd=%d, pathname=%s, flags=%d, errno=%d (%s)", dirfd, reworked_path, flags,
                 errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int open(const char *pathname, int flags, ... /* mode_t mode */) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;
    va_list args;
    va_start(args, flags);

    LDFL_LOG_CALL("open called: pathname=%s, flags=%d, mode=%o", pathname, flags, va_arg(args, mode_t));

    ldfl_rule_action_t action       = LDFL_RULE_ACT_NONE;
    int                mem_fd       = -1;
    const ldfl_rule_t *applied_rule = NULL;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path =
        apply_rules("open", pathname, match_abs, op_mask, ldfl_flags_write_intent(flags), &action, &mem_fd, &applied_rule);
    free(abs_path);
    va_end(args);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }

    int ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = mem_fd;
    } else {
        ret = ldfl_variadic_mode_wrap(real_open, reworked_path, flags);
        if (ret >= 0 && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret, "real_open failed: pathname=%s, flags=%d, errno=%d (%s)", reworked_path, flags, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int open64(const char *pathname, int flags, ... /* mode_t mode */) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;
    va_list args;
    va_start(args, flags);

    LDFL_LOG_CALL("open64 called: pathname=%s, flags=%d, mode=%o", pathname, flags, va_arg(args, mode_t));

    ldfl_rule_action_t action       = LDFL_RULE_ACT_NONE;
    int                mem_fd       = -1;
    const ldfl_rule_t *applied_rule = NULL;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path =
        apply_rules("open64", pathname, match_abs, op_mask, ldfl_flags_write_intent(flags), &action, &mem_fd, &applied_rule);
    free(abs_path);
    va_end(args);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }

    int ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = mem_fd;
    } else {
        ret = ldfl_variadic_mode_wrap(real_open64, reworked_path, flags);
        if (ret >= 0 && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret, "real_open64 failed: pathname=%s, flags=%d, errno=%d (%s)", reworked_path, flags, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int openat64(int dirfd, const char *pathname, int flags, ... /* mode_t mode */) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;
    va_list args;
    va_start(args, flags);

    LDFL_LOG_CALL("openat64 called: dirfd=%d, pathname=%s, flags=%d, mode=%o", dirfd, pathname, flags,
                  va_arg(args, mode_t));

    ldfl_rule_action_t action       = LDFL_RULE_ACT_NONE;
    int                mem_fd       = -1;
    const ldfl_rule_t *applied_rule = NULL;
    char              *abs_path = ldfl_abspath(dirfd, pathname);
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path =
        apply_rules("openat64", pathname, match_abs, op_mask, ldfl_flags_write_intent(flags), &action, &mem_fd, &applied_rule);
    free(abs_path);
    va_end(args);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }

    int ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = mem_fd;
    } else {
        ret = ldfl_variadic_mode_wrap(real_openat64, dirfd, reworked_path, flags);
        if (ret >= 0 && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret, "real_openat64 failed: dirfd=%d, pathname=%s, flags=%d, errno=%d (%s)", dirfd, reworked_path,
                 flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int rename(const char *oldpath, const char *newpath) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("rename called: oldpath=%s, newpath=%s", oldpath, newpath);

    char *reworked_oldpath = apply_rules_fdless("rename", oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless("rename", newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int ret = real_rename(reworked_oldpath, reworked_newpath);

    LDFL_LOG_ERR(ret, "real_rename failed: oldpath=%s, newpath=%s, errno=%d (%s)", reworked_oldpath, reworked_newpath,
                 errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}

int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("renameat2 called: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, flags=%u", olddirfd, oldpath,
                  newdirfd, newpath, flags);

    char *reworked_oldpath = apply_rules_fdless_at("renameat2", olddirfd, oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless_at("renameat2", newdirfd, newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int call_olddirfd = (reworked_oldpath[0] == '/') ? AT_FDCWD : olddirfd;
    int call_newdirfd = (reworked_newpath[0] == '/') ? AT_FDCWD : newdirfd;
    int ret = real_renameat2(call_olddirfd, reworked_oldpath, call_newdirfd, reworked_newpath, flags);

    LDFL_LOG_ERR(ret,
                 "real_renameat2 failed: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, flags=%d, "
                 "errno=%d (%s)",
                 olddirfd, reworked_oldpath, newdirfd, reworked_newpath, flags, errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("renameat called: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s", olddirfd, oldpath, newdirfd,
                  newpath);

    char *reworked_oldpath = apply_rules_fdless_at("renameat", olddirfd, oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless_at("renameat", newdirfd, newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int call_olddirfd = (reworked_oldpath[0] == '/') ? AT_FDCWD : olddirfd;
    int call_newdirfd = (reworked_newpath[0] == '/') ? AT_FDCWD : newdirfd;
    int ret = real_renameat(call_olddirfd, reworked_oldpath, call_newdirfd, reworked_newpath);

    LDFL_LOG_ERR(ret, "real_renameat failed: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, errno=%d (%s)", olddirfd,
                 reworked_oldpath, newdirfd, reworked_newpath, errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}

int unlink(const char *pathname) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("unlink called: pathname=%s", pathname);

    char *reworked_path = apply_rules_fdless("unlink", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_unlink(reworked_path);

    LDFL_LOG_ERR(ret, "real_unlink failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int unlinkat(int dirfd, const char *pathname, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("unlinkat called: dirfd=%d, pathname=%s, flags=%d", dirfd, pathname, flags);

    char *reworked_path = apply_rules_fdless_at("unlinkat", dirfd, pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    // When rules matched against the resolved absolute path, the reworked path is
    // absolute: use AT_FDCWD to avoid double-resolving against dirfd.
    int call_dirfd = (reworked_path[0] == '/') ? AT_FDCWD : dirfd;
    int ret = real_unlinkat(call_dirfd, reworked_path, flags);

    LDFL_LOG_ERR(ret == 0, "real_unlinkat failed: dirfd=%d, pathname=%s, flags=%d, errno=%d (%s)", dirfd, reworked_path,
                 flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int utime(const char *pathname, const struct utimbuf *times) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("utimes called: pathname=%s, times=[%ld, %ld]", pathname, (times == NULL) ? 0 : times->actime,
                  (times == NULL) ? 0 : times->modtime);

    char *reworked_path = apply_rules_fdless("utime", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_utime(reworked_path, times);

    LDFL_LOG_ERR(ret == 0, "real_utime failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int utimes(const char *pathname, const struct timeval times[2]) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("utimes called: pathname=%s, times=[%ld:%ld, %ld:%ld]", pathname,
                  (times == NULL) ? 0 : times[0].tv_sec, (times == NULL) ? 0 : times[0].tv_usec,
                  (times == NULL) ? 0 : times[1].tv_sec, (times == NULL) ? 0 : times[1].tv_usec);

    char *reworked_path = apply_rules_fdless("utimes", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_utimes(reworked_path, times);

    LDFL_LOG_ERR(ret == 0, "real_utimes failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int utimensat(int dirfd, const char *pathname, const struct timespec times[2], int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("utimensat called: dirfd=%d, pathname=%s, times=[%ld, %ld], flags=%d", dirfd, pathname,
                  (times == NULL) ? 0 : times[0].tv_sec, (times == NULL) ? 0 : times[1].tv_sec, flags);

    char *reworked_path = apply_rules_fdless_at("utimensat", dirfd, pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_utimensat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, times, flags);

    LDFL_LOG_ERR(ret == 0, "real_utimensat failed: dirfd=%d, pathname=%s, flags=%d, errno=%d (%s)", dirfd, pathname,
                 flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int access(const char *pathname, int mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("access called: pathname=%s, mode=%d", pathname, mode);

    char *reworked_path = apply_rules_fdless("access", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_access(reworked_path, mode);

    LDFL_LOG_ERR(ret == 0, "real_access failed: pathname=%s, mode=%d, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("fstatat called: dirfd=%d, pathname=%s, flags=%d", dirfd, pathname, flags);

    char *reworked_path = apply_rules_fdless_at("fstatat", dirfd, pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_fstatat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, statbuf, flags);

    LDFL_LOG_ERR(ret == 0, "real_fstatat failed: dirfd=%d, pathname=%s, flags=%d, errno=%d (%s)", dirfd, pathname,
                 flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int __xstat(int version, const char *pathname, struct stat *statbuf) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("__xstat called: version=%d, pathname=%s", version, pathname);

    char *reworked_path = apply_rules_fdless("__xstat", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real___xstat(version, reworked_path, statbuf);

    LDFL_LOG_ERR(ret == 0, "real___xstat failed: version=%d, pathname=%s, errno=%d (%s)", version, pathname, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int __xstat64(int version, const char *pathname, struct stat *statbuf) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("__xstat64 called: version=%d, pathname=%s", version, pathname);

    char *reworked_path = apply_rules_fdless("__xstat64", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real___xstat64(version, reworked_path, statbuf);

    LDFL_LOG_ERR(ret == 0, "real___xstat64 failed: version=%d, pathname=%s, errno=%d (%s)", version, pathname, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int __lxstat(int version, const char *pathname, struct stat *statbuf) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("__lxstat called: version=%d, pathname=%s", version, pathname);

    char *reworked_path = apply_rules_fdless("__lxstat", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real___lxstat(version, reworked_path, statbuf);

    LDFL_LOG_ERR(ret == 0, "real___lxstat failed: version=%d, pathname=%s, errno=%d (%s)", version, pathname, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int __fxstatat(int version, int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("__fxstatat called: version=%d, dirfd=%d, pathname=%s, flags=%d", version, dirfd, pathname, flags);

    char *reworked_path = apply_rules_fdless_at("__fxstatat", dirfd, pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real___fxstatat(version, (reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, statbuf, flags);

    LDFL_LOG_ERR(ret == 0, "real___fxstatat failed: version=%d, dirfd=%d, pathname=%s, flags=%d, errno=%d (%s)",
                 version, dirfd, pathname, flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int execve(const char *pathname, char *const argv[], char *const envp[]) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_EXEC_REDIR | LDFL_OP_DENY;

    char *argv_str = ldfl_render_nullable_array(argv);
    char *envp_str = ldfl_render_nullable_array(envp);

    LDFL_LOG_CALL("execve called: pathname=%s, argv=%s, envp=%s", pathname, argv_str, envp_str);

    char *reworked_path = apply_rules_fdless("execve", pathname, op_mask, false);
    if (reworked_path == NULL) {
        free(argv_str);
        free(envp_str);
        return -1; // errno set by the rule engine
    }
    char *original_argv0 = NULL;
    if (reworked_path && strcmp(pathname, reworked_path) != 0 && argv[0]) {
        original_argv0     = argv[0];
        ((char **)argv)[0] = reworked_path;
    }
    int ret = real_execve(reworked_path, argv, envp);

    LDFL_LOG_ERR(ret == 0, "real_execve failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    if (original_argv0) {
        ((char **)argv)[0] = original_argv0;
    }
    free(reworked_path);
    free(argv_str);
    free(envp_str);
    return ret;
}

int execl(const char *pathname, const char *arg, ...) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_EXEC_REDIR | LDFL_OP_DENY;
    va_list  args;
    va_start(args, arg);

    LDFL_LOG_CALL("execl called: pathname=%s, arg=%s", pathname, arg);

    char *reworked_path = apply_rules_fdless("execl", pathname, op_mask, false);
    if (reworked_path == NULL) {
        va_end(args);
        return -1; // errno set by the rule engine
    }
    char *original_arg = NULL;
    if (reworked_path && strcmp(pathname, reworked_path) != 0) {
        original_arg = (char *)arg;
        arg          = reworked_path;
    }
    int ret = ldfl_variadic_str_wrap(real_execl, arg, reworked_path, arg);

    LDFL_LOG_ERR(ret == 0, "real_execl failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    if (original_arg) {
        arg = original_arg;
    }
    free(reworked_path);
    va_end(args);
    return ret;
}

int execlp(const char *file, const char *arg, ...) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_EXEC_REDIR | LDFL_OP_DENY;
    va_list  args;
    va_start(args, arg);

    LDFL_LOG_CALL("execlp called: file=%s, arg=%s", file, arg);

    char *reworked_path = apply_rules_fdless("execlp", file, op_mask, false);
    if (reworked_path == NULL) {
        va_end(args);
        return -1; // errno set by the rule engine
    }
    char *original_arg = NULL;
    if (reworked_path && strcmp(file, reworked_path) != 0) {
        original_arg = (char *)arg;
        arg          = reworked_path;
    }
    int ret = ldfl_variadic_str_wrap(real_execlp, arg, reworked_path, arg);

    LDFL_LOG_ERR(ret == 0, "real_execlp failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    if (original_arg) {
        arg = original_arg;
    }
    free(reworked_path);
    va_end(args);
    return ret;
}

int execv(const char *pathname, char *const argv[]) {
    RINIT;
    uint64_t op_mask  = LDFL_OP_NOOP | LDFL_OP_EXEC_REDIR | LDFL_OP_DENY;
    char    *argv_str = ldfl_render_nullable_array(argv);

    LDFL_LOG_CALL("execv called: pathname=%s, argv=%s", pathname, argv_str);

    char *reworked_path = apply_rules_fdless("execv", pathname, op_mask, false);
    if (reworked_path == NULL) {
        free(argv_str);
        return -1; // errno set by the rule engine
    }
    char *original_argv0 = NULL;
    if (reworked_path && strcmp(pathname, reworked_path) != 0 && argv[0]) {
        original_argv0     = argv[0];
        ((char **)argv)[0] = reworked_path;
    }
    int ret = real_execv(reworked_path, argv);

    LDFL_LOG_ERR(ret == 0, "real_execv failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    if (original_argv0) {
        ((char **)argv)[0] = original_argv0;
    }
    free(reworked_path);
    free(argv_str);
    return ret;
}

int execvp(const char *file, char *const argv[]) {
    RINIT;
    uint64_t op_mask  = LDFL_OP_NOOP | LDFL_OP_EXEC_REDIR | LDFL_OP_DENY;
    char    *argv_str = ldfl_render_nullable_array(argv);

    LDFL_LOG_CALL("execvp called: file=%s, argv=%s", file, argv_str);

    char *reworked_path = apply_rules_fdless("execvp", file, op_mask, false);
    if (reworked_path == NULL) {
        free(argv_str);
        return -1; // errno set by the rule engine
    }
    char *original_argv0 = NULL;
    if (reworked_path && strcmp(file, reworked_path) != 0 && argv[0]) {
        original_argv0     = argv[0];
        ((char **)argv)[0] = reworked_path;
    }
    int ret = real_execvp(reworked_path, argv);

    LDFL_LOG_ERR(ret == 0, "real_execvp failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    if (original_argv0) {
        ((char **)argv)[0] = original_argv0;
    }
    free(reworked_path);
    free(argv_str);
    return ret;
}

DIR *opendir(const char *name) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("opendir called: name=%s", name);

    char *reworked_path = apply_rules_fdless("opendir", name, op_mask, false);
    if (reworked_path == NULL) {
        return NULL; // errno set by the rule engine
    }
    DIR *ret = real_opendir(reworked_path);

    LDFL_LOG_ERR(ret != NULL, "real_opendir failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int mkdir(const char *pathname, mode_t mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("mkdir called: pathname=%s, mode=%o", pathname, mode);

    ldfl_rule_action_t action        = LDFL_RULE_ACT_NONE;
    const ldfl_rule_t *applied_rule  = NULL;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path = apply_rules("mkdir", pathname, match_abs, op_mask, true, &action, NULL, &applied_rule);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_mkdir(reworked_path, mode);
    if (ret == 0 && ldfl_rule_is_perm(applied_rule)) {
        ldfl_apply_perm(applied_rule, reworked_path);
    }

    LDFL_LOG_ERR(ret == 0, "real_mkdir failed: pathname=%s, mode=%d, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int mkdirat(int dirfd, const char *pathname, mode_t mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("mkdirat called: dirfd=%d, pathname=%s, mode=%o", dirfd, pathname, mode);

    ldfl_rule_action_t action        = LDFL_RULE_ACT_NONE;
    const ldfl_rule_t *applied_rule  = NULL;
    char              *abs_path = ldfl_abspath(dirfd, pathname);
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path = apply_rules("mkdirat", pathname, match_abs, op_mask, true, &action, NULL, &applied_rule);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_mkdirat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, mode);
    if (ret == 0 && ldfl_rule_is_perm(applied_rule)) {
        ldfl_apply_perm(applied_rule, reworked_path);
    }

    LDFL_LOG_ERR(ret == 0, "real_mkdirat failed: dirfd=%d, pathname=%s, mode=%d, errno=%d (%s)", dirfd, reworked_path,
                 mode, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int rmdir(const char *pathname) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("rmdir called: pathname=%s", pathname);

    char *reworked_path = apply_rules_fdless("rmdir", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_rmdir(reworked_path);

    LDFL_LOG_ERR(ret == 0, "real_rmdir failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int chdir(const char *pathname) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("chdir called: pathname=%s", pathname);

    char *reworked_path = apply_rules_fdless("chdir", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_chdir(reworked_path);

    LDFL_LOG_ERR(ret == 0, "real_chdir failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int symlink(const char *target, const char *linkpathname) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("symlink called: target=%s, linkpathname=%s", target, linkpathname);

    char *reworked_linkpathname = apply_rules_fdless("symlink", linkpathname, op_mask, true);
    if (reworked_linkpathname == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_target = apply_rules_fdless("symlink", target, op_mask, true);
    if (reworked_target == NULL) {
        free(reworked_linkpathname);
        return -1;
    }
    int ret = real_symlink(reworked_target, reworked_linkpathname);

    LDFL_LOG_ERR(ret == 0, "real_symlink failed: target=%s, linkpathname=%s, errno=%d (%s)", reworked_target,
                 reworked_linkpathname, errno, strerror(errno));

    free(reworked_linkpathname);
    free(reworked_target);
    return ret;
}

ssize_t readlink(const char *pathname, char *buf, size_t bufsiz) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("readlink called: pathname=%s, bufsiz=%zu", pathname, bufsiz);

    char *reworked_path = apply_rules_fdless("readlink", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_readlink(reworked_path, buf, bufsiz);

    LDFL_LOG_ERR(ret != -1, "real_readlink failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int link(const char *oldpath, const char *newpath) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("link called: oldpath=%s, newpath=%s", oldpath, newpath);

    char *reworked_oldpath = apply_rules_fdless("link", oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless("link", newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int ret = real_link(reworked_oldpath, reworked_newpath);

    LDFL_LOG_ERR(ret == 0, "real_link failed: oldpath=%s, newpath=%s, errno=%d (%s)", reworked_oldpath,
                 reworked_newpath, errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}

int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("linkat called: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, flags=%d", olddirfd, oldpath,
                  newdirfd, newpath, flags);

    char *reworked_oldpath = apply_rules_fdless_at("linkat", olddirfd, oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless_at("linkat", newdirfd, newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int call_olddirfd = (reworked_oldpath[0] == '/') ? AT_FDCWD : olddirfd;
    int call_newdirfd = (reworked_newpath[0] == '/') ? AT_FDCWD : newdirfd;
    int ret = real_linkat(call_olddirfd, reworked_oldpath, call_newdirfd, reworked_newpath, flags);

    LDFL_LOG_ERR(ret == 0,
                 "real_linkat failed: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, flags=%d, "
                 "errno=%d (%s)",
                 olddirfd, reworked_oldpath, newdirfd, reworked_newpath, flags, errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}

int chmod(const char *pathname, mode_t mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("chmod called: pathname=%s, mode=%o", pathname, mode);

    char *reworked_path = apply_rules_fdless("chmod", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_chmod(reworked_path, mode);

    LDFL_LOG_ERR(ret == 0, "real_chmod failed: pathname=%s, mode=%d, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int truncate(const char *pathname, off_t length) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("truncate called: pathname=%s, length=%ld", pathname, length);

    char *reworked_path = apply_rules_fdless("truncate", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_truncate(reworked_path, length);

    LDFL_LOG_ERR(ret == 0, "real_truncate failed: pathname=%s, length=%ld, errno=%d (%s)", reworked_path, length, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int faccessat(int dirfd, const char *pathname, int mode, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("faccessat called: dirfd=%d, pathname=%s, mode=%d, flags=%d", dirfd, pathname, mode, flags);

    char *reworked_path = apply_rules_fdless_at("faccessat", dirfd, pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_faccessat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, mode, flags);

    LDFL_LOG_ERR(ret == 0, "real_faccessat failed: dirfd=%d, pathname=%s, mode=%d, flags=%d, errno=%d (%s)", dirfd,
                 reworked_path, mode, flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int stat(const char *pathname, struct stat *statbuf) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("stat called: pathname=%s", pathname);

    char *reworked_path = apply_rules_fdless("stat", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_stat(reworked_path, statbuf);

    LDFL_LOG_ERR(ret == 0, "real_stat failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int lstat(const char *pathname, struct stat *statbuf) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("lstat called: pathname=%s", pathname);

    char *reworked_path = apply_rules_fdless("lstat", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_lstat(reworked_path, statbuf);

    LDFL_LOG_ERR(ret == 0, "real_lstat failed: pathname=%s, errno=%d (%s)", reworked_path, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int lchown(const char *pathname, uid_t owner, gid_t group) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("lchown called: pathname=%s, owner=%d, group=%d", pathname, owner, group);

    char *reworked_path = apply_rules_fdless("lchown", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_lchown(reworked_path, owner, group);

    LDFL_LOG_ERR(ret == 0, "real_lchown failed: pathname=%s, owner=%d, group=%d, errno=%d (%s)", reworked_path, owner,
                 group, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int chown(const char *pathname, uid_t owner, gid_t group) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("chown called: pathname=%s, owner=%d, group=%d", pathname, owner, group);

    char *reworked_path = apply_rules_fdless("chown", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_chown(reworked_path, owner, group);

    LDFL_LOG_ERR(ret == 0, "real_chown failed: pathname=%s, owner=%d, group=%d, errno=%d (%s)", reworked_path, owner,
                 group, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int fchmodat(int dirfd, const char *pathname, mode_t mode, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("fchmodat called: dirfd=%d, pathname=%s, mode=%o, flags=%d", dirfd, pathname, mode, flags);

    char *reworked_path = apply_rules_fdless_at("fchmodat", dirfd, pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_fchmodat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, mode, flags);

    LDFL_LOG_ERR(ret == 0, "real_fchmodat failed: dirfd=%d, pathname=%s, mode=%d, flags=%d, errno=%d (%s)", dirfd,
                 reworked_path, mode, flags, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int symlinkat(const char *target, int newdirfd, const char *linkpathname) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("symlinkat called: target=%s, newdirfd=%d, linkpathname=%s", target, newdirfd, linkpathname);

    char *reworked_target = apply_rules_fdless("symlinkat", target, op_mask, true);
    if (reworked_target == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_linkpathname = apply_rules_fdless_at("symlinkat", newdirfd, linkpathname, op_mask, true);
    if (reworked_linkpathname == NULL) {
        free(reworked_target);
        return -1;
    }
    int ret = real_symlinkat(reworked_target, newdirfd, reworked_linkpathname);

    LDFL_LOG_ERR(ret == 0, "real_symlinkat failed: target=%s, newdirfd=%d, linkpathname=%s, errno=%d (%s)",
                 reworked_target, newdirfd, reworked_linkpathname, errno, strerror(errno));

    free(reworked_target);
    free(reworked_linkpathname);
    return ret;
}

int mkfifo(const char *pathname, mode_t mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("mkfifo called: pathname=%s, mode=%o", pathname, mode);

    char *reworked_path = apply_rules_fdless("mkfifo", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_mkfifo(reworked_path, mode);

    LDFL_LOG_ERR(ret == 0, "real_mkfifo failed: pathname=%s, mode=%d, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

int mkfifoat(int dirfd, const char *pathname, mode_t mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("mkfifoat called: dirfd=%d, pathname=%s, mode=%o", dirfd, pathname, mode);

    char *reworked_path = apply_rules_fdless_at("mkfifoat", dirfd, pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_mkfifoat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, mode);

    LDFL_LOG_ERR(ret == 0, "real_mkfifoat failed: dirfd=%d, pathname=%s, mode=%d, errno=%d (%s)", dirfd, reworked_path,
                 mode, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int mknodat(int dirfd, const char *pathname, mode_t mode, dev_t dev) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("mknodat called: dirfd=%d, pathname=%s, mode=%o, dev=%lu", dirfd, pathname, mode, (unsigned long)dev);

    char *reworked_path = apply_rules_fdless_at("mknodat", dirfd, pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_mknodat((reworked_path[0]=='/')?AT_FDCWD:dirfd, reworked_path, mode, dev);

    LDFL_LOG_ERR(ret == 0, "real_mknodat failed: dirfd=%d, pathname=%s, mode=%d, dev=%ld, errno=%d (%s)", dirfd,
                 reworked_path, mode, dev, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int mknod(const char *pathname, mode_t mode, dev_t dev) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("mknod called: pathname=%s, mode=%o, dev=%lu", pathname, mode, (unsigned long)dev);

    char *reworked_path = apply_rules_fdless("mknod", pathname, op_mask, true);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_mknod(reworked_path, mode, dev);

    LDFL_LOG_ERR(ret == 0, "real_mknod failed: pathname=%s, mode=%d, dev=%ld, errno=%d (%s)", reworked_path, mode, dev,
                 errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int statx(int dirfd, const char *restrict pathname, int flags, unsigned int mask, struct statx *restrict statxbuf) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("statx called: dirfd=%d, pathname=%s, flags=%d, mask=%u", dirfd, pathname, flags, mask);

    char *reworked_path = apply_rules_fdless("statx", pathname, op_mask, false);
    if (reworked_path == NULL) {
        return -1; // errno set by the rule engine
    }
    int ret = real_statx(dirfd, reworked_path, flags, mask, statxbuf);

    LDFL_LOG_ERR(ret == 0, "real_statx failed: dirfd=%d, pathname=%s, flags=%d, mask=%d, errno=%d (%s)", dirfd,
                 reworked_path, flags, mask, errno, strerror(errno));

    free(reworked_path);
    return ret;
}

int creat(const char *pathname, mode_t mode) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("creat called: pathname=%s, mode=%o", pathname, mode);

    ldfl_rule_action_t action        = LDFL_RULE_ACT_NONE;
    int                mem_fd        = -1;
    const ldfl_rule_t *applied_rule  = NULL;
    char              *abs_path = (pathname && pathname[0] != '/') ? ldfl_abspath(AT_FDCWD, pathname) : NULL;
    const char        *match_abs = abs_path ? abs_path : ((pathname && pathname[0] == '/') ? pathname : NULL);
    char              *reworked_path = apply_rules("creat", pathname, match_abs, op_mask, true, &action, &mem_fd, &applied_rule);
    free(abs_path);
    if (action == LDFL_RULE_ACT_DENY || action == LDFL_RULE_ACT_FAIL) {
        free(reworked_path);
        if (errno == 0) {
            errno = EACCES;
        }
        return -1;
    }

    int ret;
    if (action == LDFL_RULE_ACT_MEM_OPEN || action == LDFL_RULE_ACT_MEM_DATA) {
        ret = mem_fd;
    } else {
        ret = real_creat(reworked_path, mode);
        if (ret >= 0 && ldfl_rule_is_perm(applied_rule)) {
            ldfl_apply_perm(applied_rule, reworked_path);
        }
    }

    LDFL_LOG_ERR(ret >= 0, "real_creat failed: pathname=%s, mode=%d, errno=%d (%s)", reworked_path, mode, errno,
                 strerror(errno));

    free(reworked_path);
    return ret;
}

#if defined(__APPLE__)
int renamex_np(const char *oldpath, const char *newpath, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("renamex_np called: oldpath=%s, newpath=%s, flags=%d", oldpath, newpath, flags);

    char *reworked_oldpath = apply_rules_fdless("renamex_np", oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless("renamex_np", newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int ret = real_renamex_np(reworked_oldpath, reworked_newpath, flags);

    LDFL_LOG_ERR(ret == 0, "real_renamex_np failed: oldpath=%s, newpath=%s, flags=%d, errno=%d (%s)", reworked_oldpath,
                 reworked_newpath, flags, errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}

int renameatx_np(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    RINIT;
    uint64_t op_mask = LDFL_OP_NOOP | LDFL_OP_PATH_REDIR | LDFL_OP_MEM_OPEN | LDFL_OP_MEM_DATA | LDFL_OP_RO |
                       LDFL_OP_PERM | LDFL_OP_DENY;

    LDFL_LOG_CALL("renameatx_np called: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, flags=%d", olddirfd, oldpath,
                  newdirfd, newpath, flags);

    char *reworked_oldpath = apply_rules_fdless("renamexat_np", oldpath, op_mask, true);
    if (reworked_oldpath == NULL) {
        return -1; // errno set by the rule engine
    }
    char *reworked_newpath = apply_rules_fdless("renamexat_np", newpath, op_mask, true);
    if (reworked_newpath == NULL) {
        free(reworked_oldpath);
        return -1;
    }
    int ret = real_renameatx_np(olddirfd, reworked_oldpath, newdirfd, reworked_newpath, flags);

    LDFL_LOG_ERR(ret == 0,
                 "real_renameatx_np failed: olddirfd=%d, oldpath=%s, newdirfd=%d, newpath=%s, "
                 "flags=%d, errno=%d (%s)",
                 olddirfd, reworked_oldpath, newdirfd, reworked_newpath, flags, errno, strerror(errno));

    free(reworked_oldpath);
    free(reworked_newpath);
    return ret;
}
#endif

#endif
/** @endcond */
