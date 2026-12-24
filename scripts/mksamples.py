#!/usr/bin/env python3
"""Writes tests/samples from nothing (no third-party content).

Until the UPX codec arrives these are plain files, stored as they are:
  plain.txt  English-like text
  code.bin   bytes shaped like x86 code (opcodes, call/jump displacements)
  mixed.bin  code around 140,000 random bytes (kept out of the model)
  setup.bin  shaped like an installer: code, then deflate streams (zlib's
             and bare, at several levels, one cut into flushes, one of random
             bytes) with small headers between them
  vise.bin   shaped like Installer VISE's archive: deflate streams whose
             bytes are swapped in pairs
             (another zlib library may write other streams: the committed
             file is the one the hashes are of)
"""
import os, random, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'tests', 'samples')
os.makedirs(OUT, exist_ok=True)
rnd = random.Random(20261218)

words = ('the packed file comes back byte for byte or nothing is written '
         'unpack model rebuild stream header section loader filter call jump').split()
with open(os.path.join(OUT, 'plain.txt'), 'w', newline='\n') as f:
    for _ in range(120):
        f.write(' '.join(rnd.choice(words) for _ in range(rnd.randint(6, 14))) + '.\n')

code = bytearray()
ops = [b'\x55', b'\x89\xe5', b'\x83\xec\x10', b'\x8b\x45\x08', b'\x5d', b'\xc3', b'\x31\xc0', b'\x50', b'\x58']
while len(code) < 6000:
    r = rnd.random()
    if r < 0.15:
        code += b'\xe8' + (0x1000 - len(code) + rnd.randint(-64, 64) & 0xffffffff).to_bytes(4, 'little')
    elif r < 0.2:
        code += b'\xe9' + rnd.randint(-200, 200).to_bytes(4, 'little', signed=True)
    else:
        code += rnd.choice(ops)
with open(os.path.join(OUT, 'code.bin'), 'wb') as f:
    f.write(bytes(code))

# code, then bytes that look already compressed (random), then code again:
# the middle goes into the .pea as it is, not through the model
with open(os.path.join(OUT, 'mixed.bin'), 'wb') as f:
    f.write(bytes(code[:3000]) + bytes(rnd.getrandbits(8) for _ in range(140000)) + bytes(code[3000:]))


def deflate(data, level, raw, flush=0):
    c = zlib.compressobj(level, zlib.DEFLATED, -15 if raw else 15, 8)
    out = b''
    if flush:
        for i in range(0, len(data), flush):
            out += c.compress(data[i:i + flush]) + c.flush(zlib.Z_SYNC_FLUSH)
    else:
        out = c.compress(data)
    return out + c.flush()


text = open(os.path.join(OUT, 'plain.txt'), 'rb').read()
parts = [(text[:5000], 6, False, 0), (bytes(code), 9, True, 0), (text[2000:], 1, False, 0),
         (text[::-1], 9, True, 1500), (bytes(rnd.getrandbits(8) & 15 for _ in range(6000)), 5, True, 0),
         (bytes(rnd.getrandbits(8) for _ in range(5000)), 6, False, 0),
         (b'MZ' + bytes(62) + bytes(code[::-1]), 6, False, 0)]
with open(os.path.join(OUT, 'setup.bin'), 'wb') as f:
    f.write(bytes(code[:2000]))
    for k, (d, level, raw, flush) in enumerate(parts):
        z = deflate(d, level, raw, flush)
        f.write(b'FILE%04d' % k + len(d).to_bytes(4, 'little') + len(z).to_bytes(4, 'little') + z)
    f.write(bytes(code[2000:2500]))


def swap(b):
    b = bytearray(b)
    b[0::2], b[1::2] = b[1::2], b[0::2]
    return bytes(b)


# as Installer VISE's: its mark, then streams back to back (at odd and even
# offsets) with every pair of bytes swapped, from an odd offset of the file
z = b''.join(deflate(d, 6, False) for d in (text, bytes(code), text[1:4001], bytes(code[::-1])))
bare = deflate(bytes(rnd.getrandbits(8) & 31 for _ in range(9000)), 6, True)
z += b'DATA' + bare
z += b'\0' * (len(z) & 1)
with open(os.path.join(OUT, 'vise.bin'), 'wb') as f:
    f.write(bytes(code[:1001]) + swap(z) + bytes(code[1001:1500]) + b'ESIV\0\0\0\0')
