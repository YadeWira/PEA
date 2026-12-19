#!/usr/bin/env python3
"""Writes tests/samples from nothing (no third-party content).

Until the UPX codec arrives these are plain files, stored as they are:
  plain.txt  English-like text
  code.bin   bytes shaped like x86 code (opcodes, call/jump displacements)
  mixed.bin  code around 140,000 random bytes (kept out of the model)
"""
import os, random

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
