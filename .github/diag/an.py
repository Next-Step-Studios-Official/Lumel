import re
import sys

lines = open(sys.argv[1], errors='replace').read().splitlines()
gcw = []
for i, l in enumerate(lines):
    m = re.match(r'GCW ser=(\d+) ptr=(0x[0-9a-f]+) size=(\d+)', l)
    if m:
        gcw.append((i, int(m.group(1)), m.group(2), int(m.group(3))))


def swept(ser, after):
    return [g[0] for g in gcw if g[1] == ser and g[0] > after]


print('lines=%d gcw_lines=%d' % (len(lines), len(gcw)))
for i, l in enumerate(lines):
    if not l.startswith('BT '):
        continue
    if 'putkey' in l or 'put done' in l or l.startswith('BT get'):
        parts = re.findall(r'(\w+)=(\S+)', l)
        out = []
        for k, v in parts:
            if k in ('kp', 'r', 'keys', 'vals') and re.match(r'^0x', v):
                out.append('%s=%s' % (k, v[-6:]))
            elif k in ('ks', 'rs', 'kss', 'vss') and v.isdigit():
                s = int(v)
                if s:
                    sw = swept(s, i)
                    out.append('%s:%d->%s' % (k, s, sw[:6] if sw else 'live'))
                else:
                    out.append('%s:0' % k)
            elif k in ('key', 'found', 'rlen', 'len', 'i', 'k0', 'k1', 'k2'):
                out.append('%s=%s' % (k, v))
        print(i, ' '.join(out))
print('--- GCW from 200:')
for g in gcw:
    if g[0] >= 200:
        print(g[0], 'ser', g[1], g[2][-6:], 'size', g[3])
