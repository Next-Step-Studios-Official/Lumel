import sys
from pathlib import Path

mode = sys.argv[1]
p = Path("runtime/v2_gc.h")
s = p.read_text()


def sub(old, new):
    global s
    assert s.count(old) == 1, "pattern missing: " + old[:60]
    s = s.replace(old, new, 1)


if mode == "nosweep":
    sub(
        "            if (!cur->mark) {\n                if (prev) prev->next = nxt;\n",
        "            if (0) {\n                if (prev) prev->next = nxt;\n",
    )
elif mode == "fullstack":
    sub(
        "    /* Conservative stack scan: current frame up to the stack high address. */\n"
        "    if (lm2_gc_stack_hi > here) {\n"
        "        lm2_gc_scan_words(&ctx, (void*)here, (size_t)(lm2_gc_stack_hi - here));\n",
        "    /* full stack scan including 8 KiB below here */\n"
        "    {\n"
        "        uintptr_t fs = (here > 8192u && here - 8192u > lm2_gc_stack_lo) ? here - 8192u : lm2_gc_stack_lo;\n"
        "        fs &= ~(uintptr_t)7;\n"
        "        if (lm2_gc_stack_hi > fs) lm2_gc_scan_words(&ctx, (void*)fs, (size_t)(lm2_gc_stack_hi - fs));\n"
        "    }\n"
        "    if (0 && lm2_gc_stack_hi > here) {\n"
        "        lm2_gc_scan_words(&ctx, (void*)here, (size_t)(lm2_gc_stack_hi - here));\n",
    )
else:
    raise SystemExit("unknown mode")

p.write_text(s)
print("gcx patched", mode)
