from pathlib import Path

p = Path("runtime/v2_gc.h")
s = p.read_text()

HEAD = (
    "        Lm2GcHdr* cur = lm2_gc_list;\n"
    "        Lm2GcHdr* prev = NULL;\n"
    "        size_t live = 0;\n"
)
assert s.count(HEAD) == 1, "sweep header not found"

NEW = HEAD + r'''        {
            static int gcm_lines = 0;
            static int gcm_heap_budget = 300;
            size_t nm = 0, shown = 0;
            Lm2GcHdr* c2;
            for (c2 = lm2_gc_list; c2; c2 = c2->next) if (!c2->mark) nm++;
            if (nm > 0 && gcm_lines < 80) {
                uintptr_t q, blo;
                size_t zr;
                for (q = ((uintptr_t)here + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_hi; q += 8) {
                    uintptr_t w; Lm2GcHdr* mh;
                    memcpy(&w, (void*)q, 8);
                    if (!w) continue;
                    mh = lm2_gc_find_range(ranges, n, w);
                    if (mh && !mh->mark && shown < 10) {
                        fprintf(stderr, "GCMISS where=stack at=%p ptr=%p size=%zu off=%zu\n", (void*)q, (void*)w, mh->size, (size_t)(w - (uintptr_t)((char*)mh + sizeof(Lm2GcHdr))));
                        shown++; gcm_lines++;
                    }
                }
                for (zr = 0; zr + 8 <= sizeof(regs); zr += 8) {
                    uintptr_t w; Lm2GcHdr* mh;
                    memcpy(&w, (char*)&regs + zr, 8);
                    if (!w) continue;
                    mh = lm2_gc_find_range(ranges, n, w);
                    if (mh && !mh->mark && shown < 10) {
                        fprintf(stderr, "GCMISS where=regs at=%zu ptr=%p size=%zu\n", zr, (void*)w, mh->size);
                        shown++; gcm_lines++;
                    }
                }
                if (gcm_heap_budget > 0) {
                    size_t ri;
                    gcm_heap_budget--;
                    for (ri = 0; ri < lm2_gc_nroots; ri++) {
                        uintptr_t rs = (uintptr_t)lm2_gc_roots[ri].start, re = rs + lm2_gc_roots[ri].bytes;
                        for (q = (rs + 7) & ~(uintptr_t)7; q + 8 <= re; q += 8) {
                            uintptr_t w; Lm2GcHdr* mh;
                            memcpy(&w, (void*)q, 8);
                            if (!w) continue;
                            mh = lm2_gc_find_range(ranges, n, w);
                            if (mh && !mh->mark && shown < 10) {
                                fprintf(stderr, "GCMISS where=global at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                                shown++; gcm_lines++;
                            }
                        }
                    }
                    for (c2 = lm2_gc_list; c2; c2 = c2->next) {
                        uintptr_t hs, he;
                        if (!c2->mark) continue;
                        hs = (uintptr_t)((char*)c2 + sizeof(Lm2GcHdr)); he = hs + c2->size;
                        for (q = (hs + 7) & ~(uintptr_t)7; q + 8 <= he; q += 8) {
                            uintptr_t w; Lm2GcHdr* mh;
                            memcpy(&w, (void*)q, 8);
                            if (!w) continue;
                            mh = lm2_gc_find_range(ranges, n, w);
                            if (mh && !mh->mark && shown < 10) {
                                fprintf(stderr, "GCMISS where=heap at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                                shown++; gcm_lines++;
                            }
                        }
                    }
                }
                blo = (uintptr_t)here > 4096 ? (uintptr_t)here - 4096 : 0;
                if (blo < lm2_gc_stack_lo) blo = lm2_gc_stack_lo;
                for (q = (blo + 7) & ~(uintptr_t)7; q + 8 <= (uintptr_t)here; q += 8) {
                    uintptr_t w; Lm2GcHdr* mh;
                    memcpy(&w, (void*)q, 8);
                    if (!w) continue;
                    mh = lm2_gc_find_range(ranges, n, w);
                    if (mh && !mh->mark && shown < 10) {
                        fprintf(stderr, "GCMISS where=below at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                        shown++; gcm_lines++;
                    }
                }
                fprintf(stderr, "GCFINDMISS n=%zu unmarked=%zu shown=%zu\n", n, nm, shown);
            }
        }
'''

s = s.replace(HEAD, NEW, 1)
p.write_text(s)
print("gcprobe2 patched")
