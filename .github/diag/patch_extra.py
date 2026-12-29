from pathlib import Path


def patch(path, pairs):
    p = Path(path)
    s = p.read_text()
    for old, new in pairs:
        assert s.count(old) == 1, path + " pattern: " + old[:60]
        s = s.replace(old, new, 1)
    p.write_text(s)


GSER = r'''static unsigned long long lm2_gc_ser = 0;
static unsigned long long gser_of(const void* p) {
    Lm2GcHdr* h;
    uintptr_t q = (uintptr_t)p;
    if (!p) return 0;
    for (h = lm2_gc_list; h; h = h->next) {
        uintptr_t s = (uintptr_t)((char*)h + sizeof(Lm2GcHdr));
        if (q >= s && q < s + h->size) return h->gser;
    }
    return 0;
}
'''

patch("runtime/v2_gc.h", [
    (
        "    unsigned int mark;\n} Lm2GcHdr;\n",
        "    unsigned int mark;\n    unsigned long long gser;\n    unsigned long long gpad;\n} Lm2GcHdr;\n",
    ),
    (
        "static void lm2_gc_report(void) {\n",
        GSER + "static void lm2_gc_report(void) {\n",
    ),
    (
        "    h->magic = LM2_GC_MAGIC;\n    h->mark = 0;\n",
        "    h->magic = LM2_GC_MAGIC;\n    h->mark = 0;\n    h->gser = ++lm2_gc_ser;\n    h->gpad = 0;\n",
    ),
    (
        "            static int gs_miss = 0;\n            size_t nm = 0;\n",
        "            static int gs_miss = 0;\n            static int gs_w = 0;\n            size_t nm = 0;\n",
    ),
    (
        "gs_summ++; }\n                for (c2 = lm2_gc_list; c2 && gs_free < 40; c2 = c2->next) {\n",
        "gs_summ++; }\n                for (c2 = lm2_gc_list; c2; c2 = c2->next) { if (!c2->mark && c2->size <= 260 && gs_w < 3000) { gcm_log(\"GCW ser=%llu ptr=%p size=%zu\\n\", c2->gser, (void*)((char*)c2 + sizeof(Lm2GcHdr)), c2->size); gs_w++; } }\n                for (c2 = lm2_gc_list; c2 && gs_free < 40; c2 = c2->next) {\n",
    ),
])

patch("runtime/v2_c.h", [
    (
        "BT putkey key=%.16s r=%p len=%d",
        "BT putkey key=%.16s kp=%p ks=%llu r=%p rs=%llu len=%d",
    ),
    (
        "key, (void*)r, r->len, r->cap",
        "key, (void*)key, gser_of(key), (void*)r, gser_of(r), r->len, r->cap",
    ),
    (
        "r=%p len=%d keys=%p vals=%p",
        "r=%p rs=%llu len=%d keys=%p kss=%llu vals=%p vss=%llu",
    ),
    (
        "(void*)r, r->len, (void*)r->keys, (void*)r->vals",
        "(void*)r, gser_of(r), r->len, (void*)r->keys, gser_of(r->keys), (void*)r->vals, gser_of(r->vals)",
    ),
])

patch("runtime/runtime_core.h", [
    (
        "BT get key=%.16s found=%d rlen=%d",
        "BT get key=%.16s found=%d rs=%llu rlen=%d",
    ),
    (
        "key.s, i >= 0, rec.rec->len,",
        "key.s, i >= 0, gser_of(rec.rec), rec.rec->len,",
    ),
    (
        "    gcl(\"BT url_decode in=%.24s out=%.24s\\n\", sv.s, out);\n    { LmValue r = lm_text(out); free(out); return r; }\n",
        "    { LmValue r = lm_text(out); gcl(\"BT url_decode in=%.24s out=%.24s ser=%llu\\n\", sv.s, out, gser_of(r.s)); free(out); return r; }\n",
    ),
])
print("extra patched")
