from pathlib import Path

p = Path("runtime/v2_gc.h")
s = p.read_text()

ANCHOR = "static LM2_GC_NOINLINE void lm2_gc_collect_locked(void) {\n"
assert s.count(ANCHOR) == 1, "collector anchor not found"

HELPER = r'''static void gcm_log(const char* fmt, ...) {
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

'''

HEAD = (
    "        Lm2GcHdr* cur = lm2_gc_list;\n"
    "        Lm2GcHdr* prev = NULL;\n"
    "        size_t live = 0;\n"
)
assert s.count(HEAD) == 1, "sweep header not found"

PROBE = HEAD + r'''        {
            static int gcm_lines = 0;
            static int gcm_summ = 0;
            static int gcm_heap_budget = 300;
            static int gcm_first = 1;
            size_t nm = 0, shown = 0;
            Lm2GcHdr* c2;
            for (c2 = lm2_gc_list; c2; c2 = c2->next) if (!c2->mark) nm++;
            if (gcm_first) { gcm_first = 0; gcm_log("GCPROBE on n=%zu unmarked=%zu\n", n, nm); }
            if (nm > 0 && gcm_lines < 80) {
                uintptr_t q, blo;
                size_t zr;
                for (q = ((uintptr_t)here + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_hi && shown < 10; q += 8) {
                    uintptr_t w; Lm2GcHdr* mh;
                    memcpy(&w, (void*)q, 8);
                    if (!w) continue;
                    mh = lm2_gc_find_range(ranges, n, w);
                    if (mh && !mh->mark) {
                        gcm_log("GCMISS where=stack at=%p ptr=%p size=%zu off=%zu\n", (void*)q, (void*)w, mh->size, (size_t)(w - (uintptr_t)((char*)mh + sizeof(Lm2GcHdr))));
                        shown++; gcm_lines++;
                    }
                }
                for (zr = 0; zr + 8 <= sizeof(regs) && shown < 10; zr += 8) {
                    uintptr_t w; Lm2GcHdr* mh;
                    memcpy(&w, (char*)&regs + zr, 8);
                    if (!w) continue;
                    mh = lm2_gc_find_range(ranges, n, w);
                    if (mh && !mh->mark) {
                        gcm_log("GCMISS where=regs at=%zu ptr=%p size=%zu\n", zr, (void*)w, mh->size);
                        shown++; gcm_lines++;
                    }
                }
                if (gcm_heap_budget > 0) {
                    size_t ri;
                    gcm_heap_budget--;
                    for (ri = 0; ri < lm2_gc_nroots && shown < 10; ri++) {
                        uintptr_t rs = (uintptr_t)lm2_gc_roots[ri].start, re = rs + lm2_gc_roots[ri].bytes;
                        for (q = (rs + 7) & ~(uintptr_t)7; q + 8 <= re && shown < 10; q += 8) {
                            uintptr_t w; Lm2GcHdr* mh;
                            memcpy(&w, (void*)q, 8);
                            if (!w) continue;
                            mh = lm2_gc_find_range(ranges, n, w);
                            if (mh && !mh->mark) {
                                gcm_log("GCMISS where=global at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                                shown++; gcm_lines++;
                            }
                        }
                    }
                    for (c2 = lm2_gc_list; c2 && shown < 10; c2 = c2->next) {
                        uintptr_t hs, he;
                        if (!c2->mark) continue;
                        hs = (uintptr_t)((char*)c2 + sizeof(Lm2GcHdr)); he = hs + c2->size;
                        for (q = (hs + 7) & ~(uintptr_t)7; q + 8 <= he && shown < 10; q += 8) {
                            uintptr_t w; Lm2GcHdr* mh;
                            memcpy(&w, (void*)q, 8);
                            if (!w) continue;
                            mh = lm2_gc_find_range(ranges, n, w);
                            if (mh && !mh->mark) {
                                gcm_log("GCMISS where=heap at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                                shown++; gcm_lines++;
                            }
                        }
                    }
                }
                blo = (uintptr_t)here > 4096 ? (uintptr_t)here - 4096 : 0;
                if (blo < lm2_gc_stack_lo) blo = lm2_gc_stack_lo;
                for (q = (blo + 7) & ~(uintptr_t)7; q + 8 <= (uintptr_t)here && shown < 10; q += 8) {
                    uintptr_t w; Lm2GcHdr* mh;
                    memcpy(&w, (void*)q, 8);
                    if (!w) continue;
                    mh = lm2_gc_find_range(ranges, n, w);
                    if (mh && !mh->mark) {
                        gcm_log("GCMISS where=below at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                        shown++; gcm_lines++;
                    }
                }
                if (gcm_summ < 20) { gcm_log("GCFINDMISS n=%zu unmarked=%zu shown=%zu\n", n, nm, shown); gcm_summ++; }
            }
        }
'''

s = s.replace(ANCHOR, HELPER + ANCHOR, 1)
s = s.replace(HEAD, PROBE, 1)
p.write_text(s)
print("gcprobe2 patched")
