from pathlib import Path


def patch(path, pairs):
    p = Path(path)
    s = p.read_text()
    for old, new in pairs:
        assert s.count(old) == 1, path + " pattern: " + old[:50]
        s = s.replace(old, new, 1)
    p.write_text(s)


GC_HEAD = (
    "        Lm2GcHdr* cur = lm2_gc_list;\n"
    "        Lm2GcHdr* prev = NULL;\n"
    "        size_t live = 0;\n"
)

HELPERS = r'''static void gcm_log(const char* fmt, ...) {
    const char* path = getenv("LUMEL_GC_PROBE_FILE");
    FILE* f;
    va_list ap;
    if (!path || !path[0]) path = "/tmp/lumel_gcprobe.log";
    f = fopen(path, "a");
    if (!f) return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fclose(f);
}
static void gcl(const char* fmt, ...) {
    static int n = 0;
    const char* path;
    FILE* f;
    va_list ap;
    if (n >= 800) return;
    n++;
    path = getenv("LUMEL_GC_PROBE_FILE");
    if (!path || !path[0]) path = "/tmp/lumel_gcprobe.log";
    f = fopen(path, "a");
    if (!f) return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fclose(f);
}

'''

PROBE = GC_HEAD + r'''        {
            static int gs_summ = 0;
            static int gs_free = 0;
            static int gs_miss = 0;
            size_t nm = 0;
            Lm2GcHdr* c2;
            for (c2 = lm2_gc_list; c2; c2 = c2->next) if (!c2->mark) nm++;
            if (nm > 0) {
                if (gs_summ < 150) { gcm_log("GCSWEEP n=%zu unmarked=%zu here=%p gap=%zu\n", n, nm, (void*)here, (size_t)(lm2_gc_stack_hi > here ? lm2_gc_stack_hi - here : 0)); gs_summ++; }
                for (c2 = lm2_gc_list; c2 && gs_free < 40; c2 = c2->next) {
                    char* pp; size_t zz, zi; int hit = 0; char pv[45];
                    if (c2->mark) continue;
                    if (c2->size < 3 || c2->size > 900) continue;
                    pp = (char*)c2 + sizeof(Lm2GcHdr);
                    for (zz = 0; zz + 5 <= c2->size; zz++) { if (memcmp(pp + zz, "setup", 5) == 0 || memcmp(pp + zz, "accept", 6) == 0) { hit = 1; break; } }
                    if (!hit) continue;
                    for (zi = 0; zi < 44 && zi < c2->size; zi++) { unsigned char ch = (unsigned char)pp[zi]; pv[zi] = (ch >= 32 && ch < 127 && ch != '%') ? (char)ch : '.'; }
                    pv[zi] = 0;
                    gcm_log("GCFREE ptr=%p size=%zu txt=%s\n", (void*)pp, c2->size, pv);
                    gs_free++;
                }
                {
                    uintptr_t q;
                    for (q = ((uintptr_t)here + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_hi && gs_miss < 30; q += 8) {
                        uintptr_t w; Lm2GcHdr* mh;
                        memcpy(&w, (void*)q, 8);
                        if (!w) continue;
                        mh = lm2_gc_find_range(ranges, n, w);
                        if (mh && !mh->mark) { gcm_log("GCMISS where=stack at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size); gs_miss++; }
                    }
                }
            }
        }
'''

patch("runtime/v2_gc.h", [
    ("static void lm2_gc_init(void) {\n", HELPERS + "static void lm2_gc_init(void) {\n"),
    (GC_HEAD, PROBE),
])

patch("runtime/runtime_core.h", [
    (
        "    p = strstr(s.s + start - 1, needle.s);\n    return lm_num(p ? (double)(p - s.s + 1) : 0);\n",
        r'''    p = strstr(s.s + start - 1, needle.s);
    gcl("BT text_find s=%.24s needle=%.8s start=%zu res=%g\n", s.s, needle.s, start, p ? (double)(p - s.s + 1) : 0.0);
    return lm_num(p ? (double)(p - s.s + 1) : 0);
''',
    ),
    (
        r'''    { size_t n = b - a; char* s = (char*)malloc(n + 1); memcpy(s, v.s + a, n); s[n] = '\0'; { LmValue r = lm_null(); r.kind = 4; r.s = s; return r; } }
''',
        r'''    { size_t n = b - a; char* s = (char*)malloc(n + 1); memcpy(s, v.s + a, n); s[n] = '\0'; gcl("BT trim in=%.24s out=%.24s\n", v.s, s); { LmValue r = lm_null(); r.kind = 4; r.s = s; return r; } }
''',
    ),
    (
        r'''        s = (char*)malloc((size_t)ln + 1); memcpy(s, v.s + st - 1, (size_t)ln); s[ln] = '\0';
''',
        r'''        gcl("BT slice pre in=%.24s st=%d ln=%d\n", v.s, st, ln);
        s = (char*)malloc((size_t)ln + 1); memcpy(s, v.s + st - 1, (size_t)ln); s[ln] = '\0';
        gcl("BT slice post in=%.24s out=%.24s\n", v.s, s);
''',
    ),
    (
        r'''    out[j] = '\0';
    { LmValue r = lm_text(out); free(out); return r; }
}

static LmValue lm_bi_min(''',
        r'''    out[j] = '\0';
    gcl("BT url_decode in=%.24s out=%.24s\n", sv.s, out);
    { LmValue r = lm_text(out); free(out); return r; }
}

static LmValue lm_bi_min(''',
    ),
    (
        r'''    if (tv.kind != 4 || sepv.kind != 4) lm_die("split needs two texts.");
''',
        r'''    if (tv.kind != 4 || sepv.kind != 4) lm_die("split needs two texts.");
    gcl("BT split in=%.24s sep=%.4s\n", tv.s, sepv.s);
''',
    ),
    (
        r'''            if (!q) { lm_append(out, lm_text(p)); break; }
''',
        r'''            if (!q) { gcl("BT split item=%.24s\n", p); lm_append(out, lm_text(p)); break; }
''',
    ),
    (
        r'''    i = lm_rec_find(rec.rec, key.s);
    return i >= 0 ? rec.rec->vals[i] : dflt;
}
''',
        r'''    i = lm_rec_find(rec.rec, key.s);
    gcl("BT get key=%.16s found=%d rlen=%d\n", key.s, i >= 0, rec.rec->len);
    return i >= 0 ? rec.rec->vals[i] : dflt;
}
''',
    ),
])

patch("runtime/v2_c.h", [
    (
        r'''    r->keys[r->len] = key;
    r->vals[r->len] = val;
    r->len++;
    return rec;
}
''',
        r'''    r->keys[r->len] = key;
    r->vals[r->len] = val;
    r->len++;
    gcl("BT put key=%.16s vkind=%d val=%.16s\n", key, val.kind, (val.kind == 4 && val.s) ? val.s : "");
    return rec;
}
''',
    ),
])
print("gctrace patched")
