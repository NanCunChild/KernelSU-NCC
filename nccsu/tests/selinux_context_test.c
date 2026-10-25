// SPDX-License-Identifier: GPL-2.0-only
// Kernel dependency fixtures for the unmodified production C function bodies.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef uint32_t u32;
typedef unsigned int gfp_t;
#define SECSID_NULL 0
#define GFP_KERNEL 1
#define __nocfi
#define likely(x) (x)
#define SECCLASS_PROCESS 2
#define PROCESS__SETCURRENT 1
#define PROCESS__DYNTRANSITION 2
#define PROCESS__PTRACE 3

struct context { u32 user, role, type; void *mls; };
struct user_datum { u32 value; };
struct role_datum { u32 value; };
struct type_datum { u32 value; bool attribute; };
struct policydb;
struct symtab { struct policydb *policy; unsigned int kind; };
struct policydb {
    struct symtab p_users, p_roles, p_types;
    struct user_datum user;
    struct role_datum role;
    struct type_datum type;
    unsigned int index;
    unsigned int missing;
    int mls_error;
    bool valid;
};
struct sidtab {
    unsigned int calls, entries;
    int error;
    u32 sid, user, role, type;
};
struct selinux_policy { struct policydb policydb; struct sidtab *sidtab; };
struct { struct selinux_policy *policy; } selinux_state;
static struct selinux_policy visible, live;
static struct sidtab visible_sids, live_sids;
static struct selinux_policy *backup_sepolicy = &visible;
static unsigned int lookups[2], mls_calls[2], validity_calls[2];
static unsigned int copies, frees, bitmaps, live_reads, rcu_depth;
static bool fail_copy;

static void context_init(struct context *ctx) { memset(ctx, 0, sizeof(*ctx)); }
static void context_destroy(struct context *ctx)
{
    if (ctx->mls) {
        assert(bitmaps);
        --bitmaps;
        free(ctx->mls);
        ctx->mls = NULL;
    }
}
static void *symtab_search(struct symtab *table, const char *key)
{
    struct policydb *p = table->policy;
    assert(rcu_depth == 1);
    ++lookups[p->index];
    if (p->missing == table->kind)
        return NULL;
    if (table->kind == 1 && !strcmp(key, "u"))
        return &p->user;
    if (table->kind == 2 && !strcmp(key, "r"))
        return &p->role;
    if (table->kind == 3 && (!strcmp(key, "app_zygote") ||
                           (p->index == 1 && !strcmp(key, "ksu"))))
        return &p->type;
    return NULL;
}
static int mls_context_to_sid(struct policydb *p, char delimiter, char *text,
                              struct context *ctx, struct sidtab *sids, u32 def_sid)
{
    (void)sids;
    (void)def_sid;
    assert(rcu_depth == 1);
    ++mls_calls[p->index];
    if (delimiter != ':')
        return -EINVAL;
    // Own memory even on a later error, as partially parsed MLS bitmaps do.
    ctx->mls = malloc(1);
    assert(ctx->mls);
    ++bitmaps;
    if (p->mls_error)
        return p->mls_error;
    char *categories = strchr(text, ':');
    if (categories)
        *categories++ = 0;
    if (strcmp(text, "s0"))
        return -EINVAL;
    if (categories) {
        char *second = strchr(categories, ',');
        if (!second)
            return -EINVAL;
        *second++ = 0;
        if (strcmp(categories, "c512") || strcmp(second, "c768"))
            return -EINVAL;
    }
    return 0;
}
static bool policydb_context_isvalid(struct policydb *p, struct context *ctx)
{
    ++validity_calls[p->index];
    return p->valid && ctx->user == p->user.value && ctx->role == p->role.value &&
           ctx->type == p->type.value;
}
static int sidtab_context_to_sid(struct sidtab *tab, struct context *ctx, u32 *sid)
{
    assert(rcu_depth == 1);
    ++tab->calls;
    if (tab->error) {
        *sid = 0xdead; // The caller must not publish a failed live conversion.
        return tab->error;
    }
    assert(ctx->mls);
    if (!tab->entries) {
        ++tab->entries;
        tab->user = ctx->user;
        tab->role = ctx->role;
        tab->type = ctx->type;
    } else {
        assert(tab->user == ctx->user && tab->role == ctx->role && tab->type == ctx->type);
    }
    *sid = tab->sid;
    return 0;
}
static char *kmemdup_nul(const char *data, size_t size, gfp_t flags)
{
    (void)flags;
    assert(rcu_depth == 0); // GFP_KERNEL must remain outside the RCU section.
    ++copies;
    if (fail_copy)
        return NULL;
    char *copy = malloc(size + 1);
    assert(copy);
    memcpy(copy, data, size);
    copy[size] = 0;
    return copy;
}
static void kfree(void *ptr)
{
    if (ptr) {
        ++frees;
        free(ptr);
    }
}
static void rcu_read_lock(void) { assert(rcu_depth++ == 0); }
static void rcu_read_unlock(void) { assert(rcu_depth-- == 1); }
#define rcu_dereference(value) (++live_reads, (value))

// Dependencies of the real attr/current handler.
struct ksu_task_security_struct { u32 sid; };
struct cred { struct ksu_task_security_struct security; };
struct uid { unsigned int val; };
static unsigned int caller_uid;
static u32 caller_sid;
static unsigned int avc_calls, prepared, aborted, committed, original_calls;
static int setcurrent_error, transition_error, bounded_error, ptrace_error;
static bool single_threaded, fail_creds;
static u32 tracer_sid;
static struct uid current_uid(void) { return (struct uid){caller_uid}; }
static u32 current_sid(void) { return caller_sid; }
static struct cred *prepare_creds(void)
{
    ++prepared;
    if (fail_creds)
        return NULL;
    struct cred *c = malloc(sizeof(*c));
    assert(c);
    c->security.sid = caller_sid;
    return c;
}
static struct ksu_task_security_struct *selinux_cred(struct cred *c) { return &c->security; }
static void abort_creds(struct cred *c) { ++aborted; free(c); }
static void commit_creds(struct cred *c) { ++committed; caller_sid = c->security.sid; free(c); }
static bool current_is_single_threaded(void) { return single_threaded; }
static int ksu_security_bounded_transition_compat(u32 from, u32 to)
{
    assert(from == caller_sid && to == live_sids.sid);
    return bounded_error;
}
static u32 ptrace_parent_sid(void) { return tracer_sid; }
static int ksu_avc_has_perm_compat(u32 from, u32 to, unsigned int cls,
                                  unsigned int permission, void *audit)
{
    (void)audit;
    assert(cls == SECCLASS_PROCESS);
    ++avc_calls;
    if (permission == PROCESS__SETCURRENT) {
        assert(from == caller_sid && to == caller_sid);
        return setcurrent_error;
    }
    if (permission == PROCESS__DYNTRANSITION) {
        assert(from == caller_sid && to == live_sids.sid);
        return transition_error;
    }
    assert(permission == PROCESS__PTRACE && from == tracer_sid && to == live_sids.sid);
    return ptrace_error;
}
typedef int (*setprocattr_fn)(const char *, void *, size_t);
static int original_handler(const char *name, void *data, size_t size)
{
    (void)name; (void)data; (void)size;
    ++original_calls;
    return 123;
}
static struct { setprocattr_fn original; } selinux_setprocattr_hook = {original_handler};

#include "production.inc"

static void reset(void)
{
    assert(bitmaps == 0 && rcu_depth == 0);
    memset(&visible_sids, 0, sizeof(visible_sids));
    memset(&live_sids, 0, sizeof(live_sids));
    for (unsigned int i = 0; i < 2; ++i) {
        struct selinux_policy *p = i ? &live : &visible;
        memset(p, 0, sizeof(*p));
        p->policydb.index = i;
        // Different IDs catch accidental validation of a backup context
        // against the live policy and accidental use of a backup SID.
        p->policydb.user.value = 1 + i * 10;
        p->policydb.role.value = 2 + i * 10;
        p->policydb.type.value = 3 + i * 10;
        p->policydb.valid = true;
        p->policydb.p_users = (struct symtab){&p->policydb, 1};
        p->policydb.p_roles = (struct symtab){&p->policydb, 2};
        p->policydb.p_types = (struct symtab){&p->policydb, 3};
        p->sidtab = i ? &live_sids : &visible_sids;
        p->sidtab->sid = 100 + i;
    }
    selinux_state.policy = &live;
    memset(lookups, 0, sizeof(lookups));
    memset(mls_calls, 0, sizeof(mls_calls));
    memset(validity_calls, 0, sizeof(validity_calls));
    copies = frees = live_reads = 0;
    fail_copy = false;
    caller_uid = 10001;
    caller_sid = 50;
    avc_calls = prepared = aborted = committed = original_calls = 0;
    setcurrent_error = transition_error = bounded_error = ptrace_error = 0;
    single_threaded = true;
    fail_creds = false;
    tracer_sid = 0;
}
static void balanced(void)
{
    assert(bitmaps == 0 && rcu_depth == 0);
    assert(copies == frees + (fail_copy ? 1u : 0u));
    assert(prepared == aborted + committed + (fail_creds ? 1u : 0u));
}
static int convert(const char *input, u32 *sid, u32 *actual, int *actual_rc)
{
    return security_context_to_sid_with_policy(&visible, input, strlen(input), sid,
                                               SECSID_NULL, GFP_KERNEL, actual, actual_rc);
}
static int set_current(const char *input)
{
    size_t size = strlen(input);
    char *copy = malloc(size + 1);
    assert(copy);
    memcpy(copy, input, size + 1);
    int rc = my_setprocattr("current", copy, size);
    free(copy);
    return rc;
}

int main(void)
{
    const char *valid = "u:r:app_zygote:s0:c512,c768";
    const struct { const char *text; unsigned int lookups; } invalid[] = {
        {"", 0}, {"u", 0}, {"missing:r:app_zygote:s0", 1},
        {"u:missing:app_zygote:s0", 2}, {"u:r:missing:s0", 3},
        {"u:r:ksu:s0", 3}, {"u:r:app_zygote", 3},
        {"u:r:app_zygote:s9", 3}, {"u:r:app_zygote:s0:c512,c9999", 3},
        {"u::app_zygote:s0", 2}, {":r:app_zygote:s0", 1}, {"u:r::s0", 3},
    };
    u32 sid, actual;
    int actual_rc;
    for (unsigned int i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        reset();
        sid = actual = 999;
        assert(convert(invalid[i].text, &sid, &actual, &actual_rc) == -EINVAL);
        assert(sid == 0 && actual == 0);
        assert(copies == (invalid[i].text[0] ? 1u : 0u));
        assert(lookups[0] == invalid[i].lookups && lookups[1] == 0);
        assert(live_reads == 0 && live_sids.calls == 0 && visible_sids.calls == 0);
        balanced();
    }
    // No detector-specific string fast path: all unknown types behave alike.
    for (unsigned int i = 0; i < 1000; ++i) {
        char input[96];
        snprintf(input, sizeof(input), "u:r:unknown_%u_%08x:s0:c512,c768", i, i * 2654435761u);
        reset();
        assert(convert(input, &sid, &actual, &actual_rc) == -EINVAL);
        assert(copies == 1 && lookups[0] == 3 && lookups[1] == 0 && live_reads == 0);
        balanced();
    }
    // Parse success still checks each policy's own IDs and materializes both
    // SIDs. Repeated queries must not create additional entries.
    reset();
    for (unsigned int i = 0; i < 2; ++i) {
        assert(convert(valid, &sid, &actual, &actual_rc) == 0 && actual_rc == 0);
        assert(sid == 100 && actual == 101);
        assert(visible_sids.entries == 1 && live_sids.entries == 1);
        balanced();
    }
    assert(copies == 2 && lookups[0] == 6 && lookups[1] == 6);
    assert(visible_sids.user == 1 && live_sids.user == 11);
    reset();
    assert(convert(valid, &sid, NULL, NULL) == 0);
    assert(live_sids.entries == 1 && copies == 1);
    balanced();
    // The original input can be non-NUL-terminated or contain embedded NULs;
    // retain length-based copying and stock parser handling of terminators.
    reset();
    char raw[] = {'u', ':', 'r', ':', 'a', 'p', 'p', '_', 'z', 'y', 'g', 'o', 't', 'e', ':', 's', '0'};
    assert(security_context_to_sid_with_policy(&visible, raw, sizeof(raw), &sid, 0,
                                               GFP_KERNEL, &actual, &actual_rc) == 0);
    assert(!memcmp(raw, "u:r:app_zygote:s0", sizeof(raw)) && actual_rc == 0);
    balanced();
    reset();
    const char embedded[] = "u:r:app_zygote:s0\0ignored";
    assert(security_context_to_sid_with_policy(&visible, embedded, sizeof(embedded), &sid,
                                               0, GFP_KERNEL, &actual, &actual_rc) == 0);
    assert(actual_rc == 0);
    balanced();
    // Failed MLS parsing (including partially allocated state) is cleaned up.
    for (unsigned int which = 0; which < 2; ++which) {
        reset();
        (which ? &live : &visible)->policydb.mls_error = -ENOMEM;
        int rc = convert(valid, &sid, &actual, &actual_rc);
        assert(rc == (which ? 0 : -ENOMEM));
        assert(actual_rc == -ENOMEM && actual == 0 && live_sids.calls == 0);
        if (!which)
            assert(live_reads == 0);
        balanced();
    }
    for (unsigned int which = 0; which < 2; ++which) {
        reset();
        (which ? &live : &visible)->policydb.valid = false;
        assert(convert(valid, &sid, &actual, &actual_rc) == (which ? 0 : -EINVAL));
        assert(actual_rc == -EINVAL && actual == 0 && live_sids.calls == 0);
        if (!which)
            assert(live_reads == 0);
        balanced();
    }
    for (unsigned int kind = 1; kind <= 3; ++kind) {
        reset();
        live.policydb.missing = kind;
        assert(convert(valid, &sid, &actual, &actual_rc) == 0);
        assert(actual_rc == -EINVAL && actual == 0 && live_sids.calls == 0);
        balanced();
    }
    for (unsigned int which = 0; which < 2; ++which) {
        reset();
        (which ? &live : &visible)->policydb.type.attribute = true;
        assert(convert(valid, &sid, &actual, &actual_rc) == (which ? 0 : -EINVAL));
        assert(actual_rc == -EINVAL && actual == 0 && live_sids.calls == 0);
        balanced();
    }
    reset();
    fail_copy = true;
    assert(convert(valid, &sid, &actual, &actual_rc) == -ENOMEM);
    assert(sid == 0 && actual == 0 && lookups[0] == 0 && live_reads == 0);
    balanced();
    for (unsigned int which = 0; which < 2; ++which) {
        reset();
        (which ? &live_sids : &visible_sids)->error = -ENOMEM;
        assert(convert(valid, &sid, &actual, &actual_rc) == (which ? 0 : -ENOMEM));
        assert(actual_rc == (which ? -ENOMEM : 0));
        assert(actual == (which ? 0u : 101u));
        assert(visible_sids.calls == 1 && live_sids.calls == 1);
        balanced();
    }
    reset();
    live_sids.error = -ESTALE;
    assert(convert(valid, &sid, &actual, &actual_rc) == 0);
    assert(actual_rc == -ESTALE && actual == 0);
    balanced();
    // Actual handler: ordinary apps fail before parsing either payload.
    reset();
    setcurrent_error = -EACCES;
    assert(set_current(valid) == -EACCES);
    assert(set_current("\ninvalid") == -EACCES);
    assert(avc_calls == 2 && copies == 0 && prepared == 0);
    balanced();
    reset();
    assert(set_current("u:r:missing:s0") == -EINVAL);
    assert(avc_calls == 1 && copies == 1 && prepared == 0 && live_reads == 0);
    balanced();
    reset();
    assert(set_current("\ninvalid") == -EINVAL);
    assert(avc_calls == 1 && copies == 0 && prepared == 1 && aborted == 1);
    balanced();
    reset();
    assert(set_current("") == -EINVAL);
    assert(copies == 0 && prepared == 1 && aborted == 1);
    balanced();
    reset();
    fail_creds = true;
    assert(set_current("\ninvalid") == -ENOMEM);
    balanced();
    reset();
    transition_error = -EACCES;
    assert(set_current(valid) == -EACCES);
    assert(avc_calls == 2 && caller_sid == 50 && live_sids.entries == 1 && aborted == 1);
    balanced();
    reset();
    single_threaded = false;
    bounded_error = -EPERM;
    assert(set_current(valid) == -EPERM && avc_calls == 1);
    balanced();
    reset();
    tracer_sid = 77;
    ptrace_error = -EACCES;
    assert(set_current(valid) == -EACCES && avc_calls == 3 && caller_sid == 50);
    balanced();
    reset();
    assert(set_current("u:r:app_zygote:s0\n") == (int)strlen("u:r:app_zygote:s0"));
    assert(caller_sid == 101 && committed == 1 && copies == 1);
    balanced();
    reset();
    caller_uid = 0;
    assert(set_current(valid) == 123 && original_calls == 1 && copies == 0 && avc_calls == 0);
    reset();
    assert(my_setprocattr("exec", NULL, 0) == 123 && original_calls == 1 && copies == 0);
    balanced();
    puts("PASS: parser/handler failures, separate policy IDs, SID side effects, ownership, "
         "allocation faults, permission order, and 1000 unknown-type inputs (ASan/UBSan)");
    return 0;
}
