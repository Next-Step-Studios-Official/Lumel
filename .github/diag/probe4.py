from pathlib import Path


def patch(path, pairs):
    p = Path(path)
    s = p.read_text()
    for old, new in pairs:
        assert s.count(old) == 1, path + " pattern: " + old[:60]
        s = s.replace(old, new, 1)
    p.write_text(s)


HELPERS = r'''static void p4_log(const char* fmt, ...) {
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
static unsigned long long lm2_gc_ser = 0;
static int p4_vma(uintptr_t p, uintptr_t* out_lo, uintptr_t* out_hi) {
    FILE* f = fopen("/proc/self/maps", "r");
    char line[512];
    int ok = 0;
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) == 2) {
            if (p >= (uintptr_t)a && p < (uintptr_t)b) { *out_lo = (uintptr_t)a; *out_hi = (uintptr_t)b; ok = 1; break; }
        }
    }
    fclose(f);
    return ok;
}
'''

PROBE = r'''    {
        static int p4_sw = 0, p4_lines = 0, p4_cfg = 0;
        Lm2GcHdr* c4;
        uintptr_t svlo4 = 0, svhi4 = 0;
        size_t p4_mk = 0;
        p4_sw++;
        p4_vma((uintptr_t)here, &svlo4, &svhi4);
        if (!p4_cfg) { p4_cfg = 1; p4_log("P4 CFG sw=%d here=%p hi=%p lo=%p svlo=%p svhi=%p n=%zu\n", p4_sw, (void*)here, (void*)lm2_gc_stack_hi, (void*)lm2_gc_stack_lo, (void*)svlo4, (void*)svhi4, n); }
        for (c4 = lm2_gc_list; c4; c4 = c4->next) if (c4->mark) p4_mk++;
        for (c4 = lm2_gc_list; c4; c4 = c4->next) {
            char* pp4 = (char*)c4 + sizeof(Lm2GcHdr);
            uintptr_t target4, q4;
            char refs4[256];
            size_t rl4 = 0;
            int first4 = 1, off4;
            Lm2GcHdr* h4first = NULL;
            if (c4->size != 7 || memcmp(pp4, "accept", 7) != 0) continue;
            if (p4_lines >= 90) break;
            target4 = (uintptr_t)pp4;
            refs4[0] = 0;
            for (off4 = 0; off4 + 8 <= (int)sizeof(regs); off4 += 8) {
                uintptr_t w4;
                memcpy(&w4, (char*)&regs + off4, 8);
                if (w4 == target4) { rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sG%d", first4 ? "" : ",", off4); first4 = 0; break; }
            }
            if (lm2_gc_stack_hi > here) {
                for (q4 = ((uintptr_t)here + 7) & ~(uintptr_t)7; q4 + 8 <= lm2_gc_stack_hi; q4 += 8) {
                    uintptr_t w4; memcpy(&w4, (void*)q4, 8);
                    if (w4 == target4) { rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sS%ld", first4 ? "" : ",", (long)(q4 - (uintptr_t)here)); first4 = 0; break; }
                }
            }
            if (svhi4 > lm2_gc_stack_hi) {
                for (q4 = (lm2_gc_stack_hi + 7) & ~(uintptr_t)7; q4 + 8 <= svhi4; q4 += 8) {
                    uintptr_t w4; memcpy(&w4, (void*)q4, 8);
                    if (w4 == target4) { rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sA%ld", first4 ? "" : ",", (long)(q4 - lm2_gc_stack_hi)); first4 = 0; break; }
                }
            }
            if (lm2_gc_stack_lo && lm2_gc_stack_lo < (uintptr_t)here) {
                for (q4 = (lm2_gc_stack_lo + 7) & ~(uintptr_t)7; q4 + 8 <= (uintptr_t)here; q4 += 8) {
                    uintptr_t w4; memcpy(&w4, (void*)q4, 8);
                    if (w4 == target4) { rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sL%ld", first4 ? "" : ",", (long)((uintptr_t)here - q4)); first4 = 0; break; }
                }
            }
            if (svlo4 && lm2_gc_stack_lo && svlo4 < lm2_gc_stack_lo) {
                for (q4 = (svlo4 + 7) & ~(uintptr_t)7; q4 + 8 <= lm2_gc_stack_lo; q4 += 8) {
                    uintptr_t w4; memcpy(&w4, (void*)q4, 8);
                    if (w4 == target4) { rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sB%ld", first4 ? "" : ",", (long)(lm2_gc_stack_lo - q4)); first4 = 0; break; }
                }
            }
            {
                size_t ri4;
                for (ri4 = 0; ri4 < lm2_gc_nroots; ri4++) {
                    uintptr_t rs4 = (uintptr_t)lm2_gc_roots[ri4].start, re4 = rs4 + lm2_gc_roots[ri4].bytes;
                    for (q4 = (rs4 + 7) & ~(uintptr_t)7; q4 + 8 <= re4; q4 += 8) {
                        uintptr_t w4; memcpy(&w4, (void*)q4, 8);
                        if (w4 == target4) { rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sO%ld", first4 ? "" : ",", (long)(q4 - rs4)); first4 = 0; break; }
                    }
                    if (!first4) break;
                }
            }
            {
                Lm2GcHdr* h4; int hn4 = 0;
                for (h4 = lm2_gc_list; h4 && hn4 < 2; h4 = h4->next) {
                    char* hp4 = (char*)h4 + sizeof(Lm2GcHdr);
                    size_t z4;
                    if (h4 == c4) continue;
                    for (z4 = 0; z4 + 8 <= h4->size; z4++) {
                        uintptr_t w4; memcpy(&w4, hp4 + z4, 8);
                        if (w4 == target4) {
                            rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, "%sH%llu/%zu/m%d/%zu", first4 ? "" : ",", h4->gser, h4->size, (int)h4->mark, z4);
                            first4 = 0; hn4++;
                            if (!h4first) h4first = h4;
                            break;
                        }
                    }
                }
            }
            if (h4first) {
                uintptr_t t24 = (uintptr_t)((char*)h4first + sizeof(Lm2GcHdr));
                Lm2GcHdr* h5;
                int got5 = 0;
                for (h5 = lm2_gc_list; h5 && !got5; h5 = h5->next) {
                    char* hp5 = (char*)h5 + sizeof(Lm2GcHdr);
                    size_t z5;
                    if (h5 == c4 || h5 == h4first) continue;
                    for (z5 = 0; z5 + 8 <= h5->size; z5++) {
                        uintptr_t w5; memcpy(&w5, hp5 + z5, 8);
                        if (w5 == t24) {
                            rl4 += (size_t)snprintf(refs4 + rl4, sizeof(refs4) - rl4, ",C%llu/%zu/m%d/%zu", h5->gser, h5->size, (int)h5->mark, z5);
                            got5 = 1; break;
                        }
                    }
                }
            }
            p4_log("P4 sw=%d here=%p mk=%zu/%zu ser=%llu m=%d refs=%s\n", p4_sw, (void*)here, p4_mk, n, c4->gser, (int)c4->mark, refs4[0] ? refs4 : "-");
            p4_lines++;
        }
    }
'''

GC_HEAD = (
    "        Lm2GcHdr* cur = lm2_gc_list;\n"
    "        Lm2GcHdr* prev = NULL;\n"
    "        size_t live = 0;\n"
)

patch("runtime/v2_gc.h", [
    ("    unsigned int mark;\n} Lm2GcHdr;\n", "    unsigned int mark;\n    unsigned long long gser;\n    unsigned long long gpad;\n} Lm2GcHdr;\n"),
    ("static void lm2_gc_report(void) {\n", HELPERS + "static void lm2_gc_report(void) {\n"),
    ("    h->magic = LM2_GC_MAGIC;\n    h->mark = 0;\n", "    h->magic = LM2_GC_MAGIC;\n    h->mark = 0;\n    h->gser = ++lm2_gc_ser;\n    h->gpad = 0;\n"),
    (GC_HEAD, PROBE + GC_HEAD),
])
print("probe4 patched")
