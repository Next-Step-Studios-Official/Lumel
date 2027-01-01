from pathlib import Path


def patch(path, pairs):
    p = Path(path)
    s = p.read_text()
    for old, new in pairs:
        assert s.count(old) == 1, path + " pattern: " + old[:60]
        s = s.replace(old, new, 1)
    p.write_text(s)


HELPERS = r'''static void p3_log(const char* fmt, ...) {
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
        static int p3_count = 0;
        static int p3_sweep = 0;
        Lm2GcHdr* c3;
        p3_sweep++;
        for (c3 = lm2_gc_list; c3 && p3_count < 4; c3 = c3->next) {
            char* pp;
            if (c3->mark) continue;
            if (c3->size != 7) continue;
            pp = (char*)c3 + sizeof(Lm2GcHdr);
            if (memcmp(pp, "accept", 7) != 0) continue;
            p3_count++;
            {
                uintptr_t target = (uintptr_t)pp;
                uintptr_t q, svlo = 0, svhi = 0;
                int freg = -1, fstk = -1, flow = -1, fglob = -1, fheap = -1, fabove = -1, fbelow = -1, nrh = 0;
                size_t ri3, zr;
                unsigned long long fhser = 0; int fhmark = 0;
                p4_vma((uintptr_t)here, &svlo, &svhi);
                for (zr = 0; zr + 8 <= sizeof(regs); zr += 8) {
                    uintptr_t w; Lm2GcHdr* rh;
                    memcpy(&w, (char*)&regs + zr, 8);
                    if (w == target && freg < 0) freg = (int)zr;
                    rh = lm2_gc_find_range(ranges, n, w);
                    if (rh) {
                        if (nrh < 6) p3_log("P3 RH off=%zu ser=%llu size=%zu mark=%d\n", zr, rh->gser, rh->size, (int)rh->mark);
                        nrh++;
                    }
                }
                for (q = ((uintptr_t)here + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_hi; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { fstk = (int)(q - (uintptr_t)here); break; } }
                if (lm2_gc_stack_lo && lm2_gc_stack_lo < (uintptr_t)here) {
                    for (q = (lm2_gc_stack_lo + 7) & ~(uintptr_t)7; q + 8 <= (uintptr_t)here; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { flow = (int)((uintptr_t)here - q); break; } }
                }
                if (svlo && svlo < lm2_gc_stack_lo) {
                    for (q = (svlo + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_lo; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { fbelow = (int)(lm2_gc_stack_lo - q); break; } }
                }
                if (svhi > lm2_gc_stack_hi) {
                    for (q = (lm2_gc_stack_hi + 7) & ~(uintptr_t)7; q + 8 <= svhi; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { fabove = (int)(q - lm2_gc_stack_hi); break; } }
                }
                for (ri3 = 0; ri3 < lm2_gc_nroots; ri3++) {
                    uintptr_t rs = (uintptr_t)lm2_gc_roots[ri3].start, re = rs + lm2_gc_roots[ri3].bytes;
                    for (q = (rs + 7) & ~(uintptr_t)7; q + 8 <= re; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { fglob = (int)(q - rs); break; } }
                    if (fglob >= 0) break;
                }
                { Lm2GcHdr* h3; for (h3 = lm2_gc_list; h3 && fheap < 0; h3 = h3->next) {
                    char* hp = (char*)h3 + sizeof(Lm2GcHdr); size_t zz;
                    if (h3 == c3) continue;
                    for (zz = 0; zz + 8 <= h3->size; zz++) { uintptr_t w; memcpy(&w, hp + zz, 8); if (w == target) { fheap = (int)zz; fhser = h3->gser; fhmark = (int)h3->mark; break; } }
                } }
                p3_log("P3 ACCEPT sweep=%d ser=%llu here=%p lo=%p hi=%p svlo=%p svhi=%p regs=%d stk=%d lowstk=%d below=%d above=%d glob=%d heap=%d hser=%llu hmark=%d nrh=%d\n", p3_sweep, c3->gser, (void*)here, (void*)lm2_gc_stack_lo, (void*)lm2_gc_stack_hi, (void*)svlo, (void*)svhi, freg, fstk, flow, fbelow, fabove, fglob, fheap, fhser, fhmark, nrh);
            }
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
print("probe3 patched")
