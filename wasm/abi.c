// Pointers crossing the OPA ABI belong to this arena. Blood owns a separate
// allocator, so rewinding a host checkpoint never invalidates a live frame.
#include <stdint.h>
#define EXPORT(name) __attribute__((export_name(#name)))
typedef uint32_t u32;
typedef struct { u32 magic; char *json, *term; } Value;
typedef struct { Value *input, *data, *result; u32 id; } Context;
typedef struct Block { u32 size; struct Block *next; } Block;
static _Alignas(8) unsigned char arena[16 << 20];
static unsigned char *cursor = arena;
static Block *blocks, *stash;
// Mark live blocks so a repeated free cannot introduce cycles in the list.
#define LIVE ((Block *)(uintptr_t)1)
static char config[3 << 20], error[1024];

extern u32 bridge(u32, u32, const char *, u32, const char *, u32, const char *, u32);
extern void opa_abort(const char *);
extern Value *opa_builtin0(u32, u32);
extern Value *opa_builtin1(u32, u32, Value *);
extern Value *opa_builtin2(u32, u32, Value *, Value *);
extern Value *opa_builtin3(u32, u32, Value *, Value *, Value *);
extern Value *opa_builtin4(u32, u32, Value *, Value *, Value *, Value *);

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
    if (p < arena || p > arena + sizeof arena) fatal("invalid heap pointer");
    cursor = p;
    blocks = 0;
}
EXPORT(opa_heap_blocks_stash) void save_blocks(void) { stash = blocks; blocks = 0; }
EXPORT(opa_heap_stash_clear) void clear_stash(void) { stash = 0; }
EXPORT(opa_heap_blocks_restore) void restore_blocks(void) { blocks = stash; stash = 0; }

EXPORT(opa_malloc) void *allocate(u32 n) {
    if (n > sizeof arena) fatal("opa_malloc: failed");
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
    if ((uintptr_t)block + sizeof(Block) + n > (uintptr_t)arena + sizeof arena)
        fatal("opa_malloc: failed");
    block->size = n;
    block->next = LIVE;
    cursor = (unsigned char *)(block + 1) + n;
    return block + 1;
}

EXPORT(opa_free) void release(void *p) {
    if (!p) return;
    Block *b = (Block *)p - 1;
    if ((unsigned char *)b < arena || (unsigned char *)p > cursor || (uintptr_t)p % 8 || b->next != LIVE)
        fatal("opa_free: invalid address");
    b->next = blocks;
    blocks = b;
}

static char *copy(const char *s, u32 n) {
    char *p = allocate(n + 1);
    __builtin_memcpy(p, s, n);
    p[n] = 0;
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
    Value *v = allocate(sizeof(Value));
    *v = (Value){MAGIC, copy(json, n), copy(term, m)};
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
    char *json = v->json;
    return copy(json, length(json));
}
EXPORT(opa_value_dump) char *value_dump(Value *v) {
    if (!v) return 0;
    char *term = checked(v)->term;
    return copy(term, length(term));
}
static Value *parse(u32 op, const char *s, u32 n) {
    if (!n) return 0;
    if (n > sizeof arena || (uintptr_t)s + n < (uintptr_t)s ||
        (uintptr_t)s + n > __builtin_wasm_memory_size(0) * 65536) fatal("invalid input range");
    Value *v = (Value *)bridge(op, 0, s, n, "", 0, "", 0);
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
    u32 result = bridge(op, 0, a, length(a), b, length(b), c, length(c));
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

// Only the linker can see these two exports. The embedded data segment
// contains the validated configuration followed by both discovery tables.
EXPORT(config_addr) char *config_addr(void) { return config; }
EXPORT(check) char *check(void) {
    Value *v = (Value *)bridge(0, 0, config, length(config), "", 0, "", 0);
    if (!v) fatal(error);
    return v->json;
}
static char *next(char *s) { return s + length(s) + 1; }
EXPORT(builtins) Value *builtins(void) {
    char *s = next(config);
    return json_parse(s, length(s));
}
EXPORT(entrypoints) Value *entrypoints(void) {
    char *s = next(next(config));
    return json_parse(s, length(s));
}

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
    Value *v = (Value *)bridge(3, id, config, length(config), b, length(b), c, length(c));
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
    Value *v = run(id, value_parse(input, n), data);
    return format == 1 ? v->term : v->json;
}
