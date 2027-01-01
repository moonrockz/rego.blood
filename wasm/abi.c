// One long-lived allocation backs the SDK heap. Rewinding a host checkpoint
// never invalidates the compiled program or a live Blood frame.
#include <stdint.h>
#define EXPORT(name) __attribute__((export_name(#name)))
typedef uint32_t u32;
typedef struct { u32 magic; char *json, *term; } Value;
typedef struct { Value *input, *data, *result; u32 id; } Context;
typedef struct Block { u32 size; struct Block *next; } Block;
static unsigned char *arena, *cursor;
static u32 capacity;
static uint64_t program, tables;
static int exhausted;
static Block *blocks, *stash;
// Mark live blocks so a repeated free cannot introduce cycles in the list.
#define LIVE ((Block *)(uintptr_t)1)
static char error[1024];

extern void *blood_alloc(u32, u32);
extern void blood_free(void *, u32);
extern u32 bridge(u32, u32, uint64_t, const char *, u32, const char *, u32, const char *, u32);
extern void opa_abort(const char *);
extern Value *opa_builtin0(u32, u32);
extern Value *opa_builtin1(u32, u32, Value *);
extern Value *opa_builtin2(u32, u32, Value *, Value *);
extern Value *opa_builtin3(u32, u32, Value *, Value *, Value *);
extern Value *opa_builtin4(u32, u32, Value *, Value *, Value *, Value *);

// The linker replaces this function body with the per-policy dispatch.
// The sentinel requests plan evaluation if the stub is ever used directly.
EXPORT(policy_execute) u32 policy_execute(uint64_t frame, u32 input, u32 id) {
    return UINT32_MAX;
}

static void fatal(const char *message) {
    opa_abort(message);
    __builtin_trap();
}

static u32 length(const char *s) {
    u32 n = 0;
    while (s[n]) ++n;
    return n;
}

EXPORT(opa_heap_ptr_get) void *heap_get(void) { return cursor; }
EXPORT(opa_heap_ptr_set) void heap_set(unsigned char *p) {
    if (p < arena || p > arena + capacity) fatal("invalid heap pointer");
    cursor = p;
    blocks = 0;
}
EXPORT(opa_heap_blocks_stash) void save_blocks(void) { stash = blocks; blocks = 0; }
EXPORT(opa_heap_stash_clear) void clear_stash(void) { stash = 0; }
EXPORT(opa_heap_blocks_restore) void restore_blocks(void) { blocks = stash; stash = 0; }

static void *try_allocate(u32 n) {
    if (n > capacity) return 0;
    n = (n + 7) & ~7u;
    for (Block **b = &blocks; *b; b = &(*b)->next) {
        if ((unsigned char *)(*b + 1) > cursor) fatal("invalid free block");
        if ((*b)->size != n) continue;
        Block *found = *b;
        *b = found->next;
        found->next = LIVE;
        return found + 1;
    }
    Block *block = (Block *)(((uintptr_t)cursor + 7) & ~7u);
    if ((uintptr_t)block + sizeof(Block) + n > (uintptr_t)arena + capacity)
        return 0;
    block->size = n;
    block->next = LIVE;
    cursor = (unsigned char *)(block + 1) + n;
    return block + 1;
}

EXPORT(opa_malloc) void *allocate(u32 n) {
    void *p = try_allocate(n);
    if (!p) fatal("opa_malloc: failed");
    return p;
}

EXPORT(opa_free) void release(void *p) {
    if (!p) return;
    Block *b = (Block *)p - 1;
    if ((unsigned char *)b < arena || (unsigned char *)p > cursor || (uintptr_t)p % 8 || b->next != LIVE)
        fatal("opa_free: invalid address");
    b->next = blocks;
    blocks = b;
}

// Never throw through a Blood frame on an internal allocation failure.
// In particular a host argument can exhaust the arena while the compiled
// program is checked out. Let Blood restore it before notifying the SDK.
static u32 dispatch(u32 op, u32 id, uint64_t handle, const char *a, u32 na,
                    const char *b, u32 nb, const char *c, u32 nc) {
    exhausted = 0;
    u32 result = bridge(op, id, handle, a, na, b, nb, c, nc);
    if (exhausted) fatal("opa_malloc: failed");
    return result;
}

char *publish_text(const char *s, u32 n) {
    char *p = try_allocate(n + 1);
    if (!p) { exhausted = 1; return 0; }
    __builtin_memcpy(p, s, n);
    p[n] = 0;
    return p;
}

static char *dump(const char *s) {
    char *p = publish_text(s, length(s));
    if (!p) fatal("opa_malloc: failed");
    return p;
}

#define MAGIC 0x7265676f
static int valid(Value *v) {
    uintptr_t ptr = (uintptr_t)v;
    return ptr >= (uintptr_t)arena && ptr <= (uintptr_t)cursor - sizeof(Value)
        && ptr % 8 == 0 && v->magic == MAGIC;
}
static Value *checked(Value *v) {
    if (!valid(v)) fatal("invalid value address");
    return v;
}

Value *publish(const char *json, u32 n, const char *term, u32 m) {
    Value *v = try_allocate(sizeof(Value));
    if (!v) { exhausted = 1; return 0; }
    *v = (Value){MAGIC, publish_text(json, n), publish_text(term, m)};
    if (exhausted) return 0;
    return v;
}
u32 report(const char *text, u32 n) {
    if (n >= sizeof error) n = sizeof error - 1;
    __builtin_memcpy(error, text, n);
    error[n] = 0;
    return 0;
}
u32 size_of_value(Value *v) { return length(checked(v)->term); }
void read_value(Value *v, char *buf, u32 n) { __builtin_memcpy(buf, checked(v)->term, n); }
Value *invoke(u32 id, Value *a, Value *b, Value *c, Value *d) {
    if (d) return opa_builtin4(id, 0, a, b, c, d);
    if (c) return opa_builtin3(id, 0, a, b, c);
    if (b) return opa_builtin2(id, 0, a, b);
    if (a) return opa_builtin1(id, 0, a);
    return opa_builtin0(id, 0);
}

EXPORT(opa_value_free) void value_free(Value *v) {
    if (!v) return;
    checked(v)->magic = 0;
    release(v->json);
    release(v->term);
    release(v);
}
EXPORT(opa_json_dump) char *json_dump(Value *v) {
    if (!v) return 0;
    if (!valid(v)) {
        char message[64] = "opa_json_dump: no value at address ";
        char digits[10];
        u32 ptr = (uintptr_t)v, n = 0, pos = length(message);
        do { digits[n++] = '0' + ptr % 10; } while ((ptr /= 10));
        while (n) message[pos++] = digits[--n];
        fatal(message);
    }
    return dump(v->json);
}
EXPORT(opa_value_dump) char *value_dump(Value *v) {
    if (!v) return 0;
    return dump(checked(v)->term);
}
static void validate_input(const char *s, u32 n) {
    if (n > capacity || (uintptr_t)s + n < (uintptr_t)s ||
        (uintptr_t)s + n > __builtin_wasm_memory_size(0) * 65536) fatal("invalid input range");
}
static Value *parse(u32 op, const char *s, u32 n) {
    if (!n) return 0;
    validate_input(s, n);
    Value *v = (Value *)dispatch(op, 0, program, s, n, "", 0, "", 0);
    // Bridge statuses below the heap start never represent values.
    if ((uintptr_t)v == 1) fatal("illegal utf-8");
    return v;
}
EXPORT(opa_json_parse) Value *json_parse(const char *s, u32 n) { return parse(1, s, n); }
EXPORT(opa_value_parse) Value *value_parse(const char *s, u32 n) { return parse(2, s, n); }

static u32 edit(u32 op, Value *doc, Value *path, Value *value) {
    if (!path) return 3;
    const char *a = doc ? checked(doc)->term : "null";
    const char *b = checked(path)->term;
    const char *c = op == 4 ? checked(value)->term : "";
    u32 result = dispatch(op, 0, program, a, length(a), b, length(b), c, length(c));
    if (result <= 3) return result ? result : 2;
    Value *v = checked((Value *)result);
    release(doc->json);
    release(doc->term);
    *doc = *v;
    v->magic = 0;
    release(v);
    return 0;
}
EXPORT(opa_value_add_path) u32 add_path(Value *d, Value *p, Value *v) { return edit(4, d, p, v); }
EXPORT(opa_value_remove_path) u32 remove_path(Value *d, Value *p) { return edit(5, d, p, 0); }

// The start function loads a precompiled plan. The temporary input
// buffer can be released as soon as Blood owns the compiled program.
void retain(uint64_t handle, uint64_t discovery) {
    program = handle;
    tables = discovery;
}

EXPORT(initialize) void initialize(char *plan, u32 n, u32 bytes) {
    if (program) fatal("policy already initialized");
    dispatch(0, 0, 0, plan, n, "", 0, "", 0);
    blood_free(plan, n);
    if (!program) fatal(error);
    capacity = bytes;
    arena = cursor = blood_alloc(bytes, 16);
    if (!arena) fatal("cannot allocate SDK heap");
}

static Value *table(u32 op) {
    Value *v = (Value *)dispatch(op, 0, tables, "", 0, "", 0, "", 0);
    if (!v) fatal(error);
    return v;
}
EXPORT(builtins) Value *builtins(void) { return table(6); }
EXPORT(entrypoints) Value *entrypoints(void) { return table(7); }

EXPORT(opa_eval_ctx_new) Context *new_ctx(void) {
    Context *ctx = allocate(sizeof(Context));
    *ctx = (Context){0};
    return ctx;
}
EXPORT(opa_eval_ctx_set_input) void set_input(Context *ctx, Value *v) { ctx->input = v; }
EXPORT(opa_eval_ctx_set_data) void set_data(Context *ctx, Value *v) { ctx->data = v; }
EXPORT(opa_eval_ctx_set_entrypoint) void set_id(Context *ctx, u32 id) { ctx->id = id; }
EXPORT(opa_eval_ctx_get_result) Value *get_result(Context *ctx) { return ctx->result; }

static Value *run(u32 id, Value *input, Value *data) {
    const char *b = input ? checked(input)->term : "";
    const char *c = data ? checked(data)->term : "";
    Value *v = (Value *)dispatch(3, id, program, "", 0, b, length(b), c, length(c));
    if (!v) fatal(error);
    return v;
}
EXPORT(eval) u32 evaluate(Context *ctx) {
    // Some SDKs restore a checkpoint at the start of a reusable context.
    if (cursor < (unsigned char *)(ctx + 1)) heap_set((unsigned char *)(ctx + 1));
    ctx->result = run(ctx->id, ctx->input, ctx->data);
    return 0;
}
EXPORT(opa_eval) char *evaluate_once(u32 reserved, u32 id, Value *data,
                                    const char *input, u32 n, unsigned char *heap, u32 format) {
    if (reserved) fatal("invalid reserved argument");
    heap_set(heap);
    validate_input(input, n);
    const char *base = data ? checked(data)->term : "";
    char *result = (char *)dispatch(format == 1 ? 9 : 8, id, program, "", 0,
                                  input, n, base, length(base));
    if (!result) fatal(error);
    return result;
}
