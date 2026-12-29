from pathlib import Path


def patch(path, pairs):
    p = Path(path)
    s = p.read_text()
    for old, new in pairs:
        assert s.count(old) == 1, path + " pattern: " + old[:60]
        s = s.replace(old, new, 1)
    p.write_text(s)


patch("runtime/v2_gc.h", [
    (
        "            static int gs_miss = 0;\n            size_t nm = 0;\n",
        "            static int gs_miss = 0;\n            static int gs_w = 0;\n            size_t nm = 0;\n",
    ),
    (
        "gs_summ++; }\n                for (c2 = lm2_gc_list; c2 && gs_free < 40; c2 = c2->next) {\n",
        "gs_summ++; }\n                for (c2 = lm2_gc_list; c2; c2 = c2->next) { if (!c2->mark && c2->size <= 260 && gs_w < 1500) { gcm_log(\"GCW ptr=%p size=%zu\\n\", (void*)((char*)c2 + sizeof(Lm2GcHdr)), c2->size); gs_w++; } }\n                for (c2 = lm2_gc_list; c2 && gs_free < 40; c2 = c2->next) {\n",
    ),
])

patch("runtime/v2_c.h", [
    (
        "gcl(\"BT putkey key=%.16s r=%p len=",
        "gcl(\"BT putkey key=%.16s kp=%p r=%p len=",
    ),
    (
        "key, (void*)r, r->len, r->cap",
        "key, (void*)key, (void*)r, r->len, r->cap",
    ),
])
print("extra patched")
