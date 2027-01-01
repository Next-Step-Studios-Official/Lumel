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
'''

PROBE = r'''    {
        static int p3_count = 0;
        static int p3_list = 0;
        Lm2GcHdr* c3;
        for (c3 = lm2_gc_list; c3; c3 = c3->next) {
            if (c3->mark) continue;
            if (p3_list < 90) {
                char* up = (char*)c3 + sizeof(Lm2GcHdr); size_t uz; char uv[20];
                for (uz = 0; uz < 16 && uz < c3->size; uz++) { unsigned char uc = (unsigned char)up[uz]; uv[uz] = (uc >= 32 && uc < 127) ? (char)uc : '.'; }
                uv[uz] = 0;
                p3_log("P3U ser=%llu size=%zu txt=%s\n", c3->gser, c3->size, uv);
                p3_list++;
            }
        }
        for (c3 = lm2_gc_list; c3 && p3_count < 6; c3 = c3->next) {
            char* pp; size_t zi; int ok = 1; char pv[24];
            if (c3->mark) continue;
            if (c3->size < 2 || c3->size > 40) continue;
            pp = (char*)c3 + sizeof(Lm2GcHdr);
            if (pp[c3->size - 1] != 0) continue;
            for (zi = 0; zi + 1 < c3->size; zi++) { unsigned char ch = (unsigned char)pp[zi]; if (ch < 32 || ch > 126) { ok = 0; break; } }
            if (!ok) continue;
            for (zi = 0; zi < 20 && zi + 1 < c3->size; zi++) pv[zi] = pp[zi];
            pv[zi] = 0;
            p3_count++;
            {
                uintptr_t target = (uintptr_t)pp;
                uintptr_t q; int freg = -1, fstk = -1, flow = -1, fglob = -1, fheap = -1; unsigned long long fhser = 0; int fhmark = 0;
                size_t zr;
                for (zr = 0; zr + 8 <= sizeof(regs); zr++) { uintptr_t w; memcpy(&w, (char*)&regs + zr, 8); if (w == target) { freg = (int)zr; break; } }
                for (q = ((uintptr_t)here + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_hi; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { fstk = (int)(q - (uintptr_t)here); break; } }
                if (lm2_gc_stack_lo && lm2_gc_stack_lo < (uintptr_t)here) {
                    for (q = (lm2_gc_stack_lo + 7) & ~(uintptr_t)7; q + 8 <= (uintptr_t)here; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { flow = (int)((uintptr_t)here - q); break; } }
                }
                for (zi = 0; zi < lm2_gc_nroots; zi++) {
                    uintptr_t rs = (uintptr_t)lm2_gc_roots[zi].start, re = rs + lm2_gc_roots[zi].bytes;
                    for (q = (rs + 7) & ~(uintptr_t)7; q + 8 <= re; q += 8) { uintptr_t w; memcpy(&w, (void*)q, 8); if (w == target) { fglob = (int)(q - rs); break; } }
                    if (fglob >= 0) break;
                }
                { Lm2GcHdr* h3; for (h3 = lm2_gc_list; h3 && fheap < 0; h3 = h3->next) {
                    char* hp = (char*)h3 + sizeof(Lm2GcHdr); size_t zz;
                    if (h3 == c3) continue;
                    for (zz = 0; zz + 8 <= h3->size; zz++) { uintptr_t w; memcpy(&w, hp + zz, 8); if (w == target) { fheap = (int)zz; fhser = h3->gser; fhmark = (int)h3->mark; break; } }
                } }
                p3_log("P3 txt=%s ser=%llu size=%zu here=%p lo=%p hi=%p regs=%d stk=%d lowstk=%d glob=%d heap=%d hser=%llu hmark=%d\n", pv, c3->gser, c3->size, (void*)here, (void*)lm2_gc_stack_lo, (void*)lm2_gc_stack_hi, freg, fstk, flow, fglob, fheap, fhser, fhmark);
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
