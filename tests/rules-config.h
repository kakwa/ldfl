// Rule configuration shared by tests-rules.c and tests-stress.c.
//
// All patterns are anchored on relative path prefixes so the tests can run
// without root privileges. Paths matching no rule pass through unchanged.

static const char ldfl_test_blob[] = "ldfl-memdata-payload-0123456789";

ldfl_rule_t ldfl_rule[] = {
    /* name                 search_pattern       operation           target            path_transform  final extra_options                */
    { "noop rule",          "^noop/.*",          LDFL_OP_NOOP,       NULL,             LDFL_PATH_ABS,  true,  NULL                       },
    { "deny rule",          "^denied/.*",        LDFL_OP_DENY,       NULL,             LDFL_PATH_ABS, true,  NULL                       },
    { "read-only rule",     "^readonly/.*",      LDFL_OP_RO,         NULL,             LDFL_PATH_ABS,  true,  NULL                       },
    { "mem open rule",      "^memopen/.*",       LDFL_OP_MEM_OPEN,   NULL,             LDFL_PATH_ABS, true,  NULL                       },
    { "mem data rule",      "^memdata/.*",       LDFL_OP_MEM_DATA,   ldfl_test_blob,   LDFL_PATH_ABS, true,  NULL                       },
    { "perm rule",           "^permtest/.*",      LDFL_OP_PERM,       NULL,             LDFL_PATH_ABS, true,  "nobody:nogroup|0700|0600" },
    { "perm no options",     "^permnoopts/.*",    LDFL_OP_PERM,       NULL,             LDFL_PATH_ABS, true,  NULL                       },
    { "perm bad options",    "^permbad/.*",       LDFL_OP_PERM,       NULL,             LDFL_PATH_ABS, true,  ""                                                  },
    { "perm unknown owner",  "^permunknown/.*",   LDFL_OP_PERM,       NULL,             LDFL_PATH_ABS, true, "ldfl_nosuchuser:ldfl_nosuchgroup|0777|0644" },
    { "path redirect rule",  "^srcdir/(.*)$",     LDFL_OP_PATH_REDIR, "dstdir/$1",      LDFL_PATH_ABS, true,  NULL                       },
    { "exec redirect rule",  "^bin/ls$",          LDFL_OP_EXEC_REDIR, "/bin/false",     LDFL_PATH_ABS, true,  NULL                       },
    { "broken exec redir",   "^bin/ghost$",       LDFL_OP_EXEC_REDIR, "/nonexistent-ldfl-target/ghost", LDFL_PATH_ABS, true, NULL },
    // Substituting an empty target yields an empty path: rule application fails (EINVAL).
    { "bad redir rule",      "^badredir/.*",      LDFL_OP_PATH_REDIR, "",               LDFL_PATH_ABS, true,  NULL                       },
    // Two rules with the same operation on the same pattern: the second one is
    // skipped during rule search (only the first match per operation applies).
    { "mem dup first",       "^memdup/.*",        LDFL_OP_MEM_OPEN,   NULL,             LDFL_PATH_ABS, false, NULL                       },
    { "mem dup second",      "^memdup/.*",        LDFL_OP_MEM_OPEN,   NULL,              LDFL_PATH_ABS, true,  NULL                       },
    { NULL,                 NULL,                LDFL_OP_END,        NULL,             LDFL_PATH_ABS,  true,  NULL                       } // keep this last value
};

ldfl_setting_t ldfl_setting = {
    .log_mask  = 0,          // keep the test output clean
    .log_level = LOG_ERR,
    .logger    = ldfl_dummy_logger,
};