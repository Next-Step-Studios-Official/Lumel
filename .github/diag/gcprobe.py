import sys
from pathlib import Path

mode = sys.argv[1]
p = Path("runtime/v2_gc.h")
s = p.read_text()


def sub(old, new):
    global s
    assert s.count(old) == 1, "pattern missing: " + old[:60]
    s = s.replace(old, new, 1)


STACK_OLD = (
    "    /* Conservative stack scan: current frame up to the stack high address. */\n"
    "    if (lm2_gc_stack_hi > here) {\n"
    "        lm2_gc_scan_words(&ctx, (void*)here, (size_t)(lm2_gc_stack_hi - here));\n"
    "    } else if (lm2_gc_stack_lo && here > lm2_gc_stack_lo) {\n"
    "        lm2_gc_scan_words(&ctx, (void*)lm2_gc_stack_lo, (size_t)(here - lm2_gc_stack_lo));\n"
    "    }\n"
)

SWEEP_OLD = (
    "            if (!cur->mark) {\n"
    "                if (prev) prev->next = nxt;\n"
)

if mode == "fullstack":
    sub(
        STACK_OLD,
        "    /* Conservative stack scan: full known stack range. */\n"
        "    fprintf(stderr, \"GCSTACK here=%p lo=%p hi=%p\\n\", (void*)here, (void*)lm2_gc_stack_lo, (void*)lm2_gc_stack_hi);\n"
        "    if (lm2_gc_stack_hi > here && lm2_gc_stack_hi - here < (64u * 1024u * 1024u)) {\n"
        "        uintptr_t over = (here - lm2_gc_stack_lo) & 4095u;\n"
        "        lm2_gc_scan_words(&ctx, (void*)(here - over), (size_t)(lm2_gc_stack_hi - (here - over)));\n"
        "    } else if (lm2_gc_stack_hi > here) {\n"
        "        lm2_gc_scan_words(&ctx, (void*)here, (size_t)(lm2_gc_stack_hi - here));\n"
        "    }\n",
    )
elif mode == "nosweep":
    sub(
        SWEEP_OLD,
        "            if (0) {\n"
        "                if (prev) prev->next = nxt;\n",
    )
    sub(
        "        lm2_gc_used = live;\n        lm2_gc_live = live;\n",
        "        lm2_gc_used = live;\n        lm2_gc_live = live;\n        fprintf(stderr, \"GCNOSWEEP n=%zu live=%zu\\n\", n, live);\n",
    )
elif mode == "log":
    sub(
        SWEEP_OLD,
        "            if (!cur->mark) {\n"
        "                {\n"
        "                    char* pp = (char*)cur + sizeof(Lm2GcHdr);\n"
        "                    size_t zz; int hit = 0;\n"
        "                    if (cur->size >= 11) {\n"
        "                        for (zz = 0; zz + 11 <= cur->size; zz++) {\n"
        "                            if (memcmp(pp + zz, \"export PATH\", 11) == 0) { hit = 1; break; }\n"
        "                        }\n"
        "                    }\n"
        "                    if (hit) {\n"
        "                        uintptr_t target = (uintptr_t)pp;\n"
        "                        uintptr_t q; uintptr_t in_scan = 0; uintptr_t in_low = 0; uintptr_t in_regs = 0; uintptr_t in_heap = 0; uintptr_t nearq = 0; uintptr_t nearv = 0;\n"
        "                        for (q = (uintptr_t)here; q + 8 <= lm2_gc_stack_hi; q += 8) {\n"
        "                            uintptr_t w; memcpy(&w, (void*)q, 8);\n"
        "                            if (w >= target && w < target + cur->size) { if (!in_scan) in_scan = q; }\n"
        "                            if (!nearq && w > target - 65536u && w < target + 65536u && (w < target || w >= target + cur->size)) { nearq = q; nearv = w; }\n"
        "                        }\n"
        "                        {\n"
        "                            uintptr_t lowlim = here > 262144u ? here - 262144u : 0;\n"
        "                            if (lowlim < lm2_gc_stack_lo) lowlim = lm2_gc_stack_lo;\n"
        "                            for (q = (uintptr_t)lowlim; q + 8 <= here; q += 8) {\n"
        "                                uintptr_t w; memcpy(&w, (void*)q, 8);\n"
        "                                if (w >= target && w < target + cur->size) { in_low = q; break; }\n"
        "                            }\n"
        "                        }\n"
        "                        {\n"
        "                            size_t zr; for (zr = 0; zr + 8 <= sizeof(regs); zr++) {\n"
        "                                uintptr_t w; memcpy(&w, (char*)&regs + zr, 8);\n"
        "                                if (w >= target && w < target + cur->size) { in_regs = zr + 1; break; }\n"
        "                            }\n"
        "                        }\n"
        "                        {\n"
        "                            Lm2GcHdr* hh;\n"
        "                            for (hh = lm2_gc_list; hh && !in_heap; hh = hh->next) {\n"
        "                                char* hp = (char*)hh + sizeof(Lm2GcHdr); size_t hz;\n"
        "                                if (hh == cur) continue;\n"
        "                                for (hz = 0; hz + 8 <= hh->size; hz += 8) {\n"
        "                                    uintptr_t w; memcpy(&w, hp + hz, 8);\n"
        "                                    if (w >= target && w < target + cur->size) { in_heap = 1; break; }\n"
        "                                }\n"
        "                            }\n"
        "                        }\n"
        "                        fprintf(stderr, \"GCLOG freed-export-PATH ptr=%p size=%zu here=%p in_scan=%p in_low=%p in_regs=%lu in_heap=%lu nearq=%p nearv=%p total=%zu\\n\", (void*)pp, cur->size, (void*)here, (void*)in_scan, (void*)in_low, (unsigned long)in_regs, (unsigned long)in_heap, (void*)nearq, (void*)nearv, n);\n"
        "                    }\n"
        "                }\n"
        "                if (prev) prev->next = nxt;\n",
    )
    sub(
        "        lm2_gc_used = live;\n        lm2_gc_live = live;\n",
        "        lm2_gc_used = live;\n        lm2_gc_live = live;\n        fprintf(stderr, \"GCSWEEP n=%zu live=%zu here=%p lo=%p hi=%p\\n\", n, live, (void*)here, (void*)lm2_gc_stack_lo, (void*)lm2_gc_stack_hi);\n",
    )
else:
    raise SystemExit("unknown mode")

p.write_text(s)
print("gcprobe patched", mode)
