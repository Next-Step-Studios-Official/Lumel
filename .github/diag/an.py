import re
import sys

lines = open(sys.argv[1], errors='replace').read().splitlines()
gcw = {}
for i, l in enumerate(lines):
    m = re.match(r'GCW ptr=(0x[0-9a-f]+) size=(\d+)', l)
    if m and m.group(1) not in gcw:
        gcw[m.group(1)] = (i, int(m.group(2)))
print('lines=%d gcw=%d' % (len(lines), len(gcw)))
for i, l in enumerate(lines):
    m = re.match(r'BT (putkey|put done|builtin put) (\S+)(.*)', l)
    if not m:
        continue
    kind = m.group(1)
    if kind == 'builtin put':
        print(i, l[3:60])
        continue
    key = m.group(2)
    pairs = re.findall(r'(kp|r|keys|vals)=(0x[0-9a-f]+)', m.group(3))
    out = []
    for name, a in pairs:
        if a in gcw:
            out.append('%s=%s SWEPT@%d' % (name, a[-6:], gcw[a][0]))
        else:
            out.append('%s=%s kept' % (name, a[-6:]))
    print(i, kind, key, ' '.join(out))
print('--- BT last 10')
for l in [x for x in lines if x.startswith('BT ')][-10:]:
    print(l[:140])
start = next((i for i, l in enumerate(lines) if 'POST|/setup/options' in l), None)
print('--- option req at', start)
if start is not None:
    n = 0
    for i in range(start, len(lines)):
        if lines[i].startswith('GCW '):
            print(i, lines[i])
            n += 1
            if n >= 70:
                break
