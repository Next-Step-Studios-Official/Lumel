from pathlib import Path

p = Path("runtime/v2_gc.h")
s = p.read_text()


def sub(old, new):
    global s
    assert s.count(old) == 1, "pattern missing: " + old[:60]
    s = s.replace(old, new, 1)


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

sub("static void lm2_gc_init(void) {\n", HELPER + "static void lm2_gc_init(void) {\n")
sub(
    "    lm2_gc_capture_stack();\n",
    "    lm2_gc_capture_stack();\n    { volatile char m; gcm_log(\"GCINIT at=%p lo=%p hi=%p\\n\", (void*)&m, (void*)lm2_gc_stack_lo, (void*)lm2_gc_stack_hi); }\n",
)

HEAD = (
    "        Lm2GcHdr* cur = lm2_gc_list;\n"
    "        Lm2GcHdr* prev = NULL;\n"
    "        size_t live = 0;\n"
)
assert s.count(HEAD) == 1

PROBE = HEAD + r'''        {
            static int gw_summ = 0;
            static int gw_miss = 0;
            static int gw_free = 0;
            size_t nm = 0;
            Lm2GcHdr* c2;
            for (c2 = lm2_gc_list; c2; c2 = c2->next) if (!c2->mark) nm++;
            if (nm > 0) {
                if (gw_summ < 400) { gcm_log("GCSWEEP n=%zu unmarked=%zu here=%p hi=%p gap=%zu\n", n, nm, (void*)here, (void*)lm2_gc_stack_hi, (size_t)(lm2_gc_stack_hi > here ? lm2_gc_stack_hi - here : 0)); gw_summ++; }
                {
                    uintptr_t q;
                    size_t zr;
                    for (q = ((uintptr_t)here + 7) & ~(uintptr_t)7; q + 8 <= lm2_gc_stack_hi && gw_miss < 120; q += 8) {
                        uintptr_t w; Lm2GcHdr* mh;
                        memcpy(&w, (void*)q, 8);
                        if (!w) continue;
                        mh = lm2_gc_find_range(ranges, n, w);
                        if (mh && !mh->mark) {
                            gcm_log("GCMISS where=stack at=%p ptr=%p size=%zu off=%zu\n", (void*)q, (void*)w, mh->size, (size_t)(w - (uintptr_t)((char*)mh + sizeof(Lm2GcHdr))));
                            gw_miss++;
                        }
                    }
                    for (zr = 0; zr + 8 <= sizeof(regs) && gw_miss < 120; zr += 8) {
                        uintptr_t w; Lm2GcHdr* mh;
                        memcpy(&w, (char*)&regs + zr, 8);
                        if (!w) continue;
                        mh = lm2_gc_find_range(ranges, n, w);
                        if (mh && !mh->mark) {
                            gcm_log("GCMISS where=regs at=%zu ptr=%p size=%zu\n", zr, (void*)w, mh->size);
                            gw_miss++;
                        }
                    }
                    {
                        size_t ri;
                        for (ri = 0; ri < lm2_gc_nroots && gw_miss < 120; ri++) {
                            uintptr_t rs = (uintptr_t)lm2_gc_roots[ri].start, re = rs + lm2_gc_roots[ri].bytes;
                            for (q = (rs + 7) & ~(uintptr_t)7; q + 8 <= re && gw_miss < 120; q += 8) {
                                uintptr_t w; Lm2GcHdr* mh;
                                memcpy(&w, (void*)q, 8);
                                if (!w) continue;
                                mh = lm2_gc_find_range(ranges, n, w);
                                if (mh && !mh->mark) {
                                    gcm_log("GCMISS where=global at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                                    gw_miss++;
                                }
                            }
                        }
                    }
                    for (c2 = lm2_gc_list; c2 && gw_miss < 120; c2 = c2->next) {
                        uintptr_t hs, he;
                        if (!c2->mark) continue;
                        hs = (uintptr_t)((char*)c2 + sizeof(Lm2GcHdr)); he = hs + c2->size;
                        for (q = (hs + 7) & ~(uintptr_t)7; q + 8 <= he && gw_miss < 120; q += 8) {
                            uintptr_t w; Lm2GcHdr* mh;
                            memcpy(&w, (void*)q, 8);
                            if (!w) continue;
                            mh = lm2_gc_find_range(ranges, n, w);
                            if (mh && !mh->mark) {
                                gcm_log("GCMISS where=heap at=%p ptr=%p size=%zu\n", (void*)q, (void*)w, mh->size);
                                gw_miss++;
                            }
                        }
                    }
                }
                if (gw_free < 150) {
                    for (c2 = lm2_gc_list; c2 && gw_free < 150; c2 = c2->next) {
                        char* pp; size_t zz, zi; int hit = 0;
                        char pv[45];
                        if (c2->mark) continue;
                        if (c2->size < 3 || c2->size > 600) continue;
                        pp = (char*)c2 + sizeof(Lm2GcHdr);
                        for (zz = 0; zz + 5 <= c2->size; zz++) if (memcmp(pp + zz, "setup", 5) == 0) { hit = 1; break; }
                        if (!hit) continue;
                        for (zi = 0; zi < 44 && zi < c2->size; zi++) { unsigned char ch = (unsigned char)pp[zi]; pv[zi] = (ch >= 32 && ch < 127 && ch != '%') ? (char)ch : '.'; }
                        pv[zi] = 0;
                        {
                            uintptr_t target = (uintptr_t)pp, q2;
                            int in_stk = 0, in_low = 0, in_regs = 0, in_heap = 0;
                            uintptr_t stk_at = 0, low_at = 0, a0 = ((uintptr_t)here + 7) & ~(uintptr_t)7;
                            for (q2 = a0; q2 + 8 <= lm2_gc_stack_hi && !in_stk; q2 += 8) {
                                uintptr_t w; memcpy(&w, (void*)q2, 8);
                                if (w >= target && w < target + c2->size) { in_stk = 1; stk_at = q2; }
                            }
                            for (q2 = (lm2_gc_stack_lo + 7) & ~(uintptr_t)7; q2 + 8 <= (uintptr_t)here && !in_low; q2 += 8) {
                                uintptr_t w; memcpy(&w, (void*)q2, 8);
                                if (w >= target && w < target + c2->size) { in_low = 1; low_at = q2; }
                            }
                            for (zz = 0; zz + 8 <= sizeof(regs) && !in_regs; zz += 8) {
                                uintptr_t w; memcpy(&w, (char*)&regs + zz, 8);
                                if (w >= target && w < target + c2->size) in_regs = 1;
                            }
                            {
                                Lm2GcHdr* hh;
                                for (hh = lm2_gc_list; hh && !in_heap; hh = hh->next) {
                                    char* hp; size_t hz;
                                    if (hh == c2) continue;
                                    hp = (char*)hh + sizeof(Lm2GcHdr);
                                    for (hz = 0; hz + 8 <= hh->size; hz += 8) {
                                        uintptr_t w; memcpy(&w, hp + hz, 8);
                                        if (w >= target && w < target + c2->size) { in_heap = 1; break; }
                                    }
                                }
                            }
                            gcm_log("GCFREE ptr=%p size=%zu stk=%d at=%p low=%d lowat=%p regs=%d heap=%d txt=%s\n", (void*)pp, c2->size, in_stk, (void*)stk_at, in_low, (void*)low_at, in_regs, in_heap, pv);
                            gw_free++;
                        }
                    }
                }
            }
        }
'''

sub(HEAD, PROBE)
p.write_text(s)
print("gcwatch patched")
