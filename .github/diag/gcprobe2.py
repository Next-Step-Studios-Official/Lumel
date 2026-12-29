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
            size_t nmiss = 0, k, k2, hcap = 1;
            uintptr_t* miss_s; size_t* miss_z; uintptr_t* hkey;
            Lm2GcHdr* c2;
            static int gcm_shown = 0;
            for (c2 = lm2_gc_list; c2; c2 = c2->next) if (!c2->mark) nmiss++;
            if (nmiss) {
                miss_s = (uintptr_t*)malloc(sizeof(uintptr_t) * nmiss);
                miss_z = (size_t*)malloc(sizeof(size_t) * nmiss);
                while (hcap < nmiss * 2) hcap <<= 1;
                hkey = (uintptr_t*)calloc(hcap, sizeof(uintptr_t));
                k = 0;
                for (c2 = lm2_gc_list; c2; c2 = c2->next) {
                    if (!c2->mark) {
                        uintptr_t st = (uintptr_t)((char*)c2 + sizeof(Lm2GcHdr));
                        size_t h = (size_t)(((st >> 4) * 11400714819323198485ull) & (hcap - 1));
                        miss_s[k] = st; miss_z[k] = c2->size; k++;
                        while (hkey[h]) h = (h + 1) & (hcap - 1);
                        hkey[h] = st;
                    }
                }
                {
                    uintptr_t q;
                    for (q = (uintptr_t)here; q + 8 <= lm2_gc_stack_hi; q += 8) {
                        uintptr_t w; size_t h;
                        memcpy(&w, (void*)q, 8);
                        if (!w) continue;
                        h = (size_t)(((w >> 4) * 11400714819323198485ull) & (hcap - 1));
                        while (hkey[h]) {
                            if (hkey[h] == w) {
                                if (gcm_shown < 40) {
                                    for (k2 = 0; k2 < nmiss; k2++) if (miss_s[k2] == w) { fprintf(stderr, "GCMISS where=stack at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, miss_z[k2]); gcm_shown++; break; }
                                }
                                break;
                            }
                            h = (h + 1) & (hcap - 1);
                        }
                    }
                }
                {
                    size_t zr;
                    for (zr = 0; zr + 8 <= sizeof(regs); zr++) {
                        uintptr_t w; size_t h;
                        memcpy(&w, (char*)&regs + zr, 8);
                        if (!w) continue;
                        h = (size_t)(((w >> 4) * 11400714819323198485ull) & (hcap - 1));
                        while (hkey[h]) {
                            if (hkey[h] == w) {
                                if (gcm_shown < 40) {
                                    for (k2 = 0; k2 < nmiss; k2++) if (miss_s[k2] == w) { fprintf(stderr, "GCMISS where=regs at=%zu ptr=%p size=%zu\n", zr, (void*)w, miss_z[k2]); gcm_shown++; break; }
                                }
                                break;
                            }
                            h = (h + 1) & (hcap - 1);
                        }
                    }
                }
                fprintf(stderr, "GCFINDMISS n=%zu miss=%zu\n", n, nmiss);
                free(hkey); free(miss_s); free(miss_z);
            }
        }
'''

s = s.replace(HEAD, NEW, 1)
p.write_text(s)
print("gcprobe2 patched")
