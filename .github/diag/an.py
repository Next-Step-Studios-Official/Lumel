import re
import sys

lines = open(sys.argv[1], errors='replace').read().splitlines()
start = next((i for i, l in enumerate(lines) if l.startswith('BT split in=POST|/setup/terms')), 0)
print('lines=%d terms_start=%d' % (len(lines), start))
for i in range(start, len(lines)):
    l = lines[i]
    if l.startswith('BT '):
        print(i, l[:150])
    elif l.startswith('GCSWEEP'):
        print(i, 'SWEEP', l[8:90])
    elif l.startswith('GCW '):
        print(i, l[:70])
