"""Cross-check Cortex-M0 aligned and byte paths against the reference."""
import sys
from pathlib import Path
from itertools import product
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ref.plaque256_ref import seal
if not __debug__: raise RuntimeError("Enable assertions")
sys.argv=['test','build/m0']
sys.path.insert(0,'tests')
from test_m0 import Board, KEY, CTX, IV, AD, PT, CT, TAG
b=Board(Path('build/m0/library.elf'))
key=bytes(range(32))
iv=bytes(range(12))
ad=bytes(range(16))
count=0
for n in [31,32,33,63,64,65,95,96,97,1023,1024,1025]:
    plain=bytes((j*91+23)&255 for j in range(n))
    ct,tag=seal(key,iv,ad,plain)
    for i,j in [*product(range(4),repeat=2),*((i,None) for i in range(4))]:
        src=PT+i
        dst=src if j is None else CT+j
        b.write(dst-1,b'Z'*(n+2))
        b.inputs(key,iv,plain,ad,i)
        assert b.call('plaque256_init',CTX,KEY+i,0,0)==0
        args=CTX,IV+i,AD+i,len(ad)
        assert b.call('plaque256_seal',*args,src,n,dst,TAG)==0
        assert b.read(dst-1,n+2)==b'Z'+ct+b'Z' and b.read(TAG,16)==tag
        if src!=dst: b.write(src-1,b'Z'*(n+2))
        assert b.call('plaque256_open',*args,dst,n,src,TAG)==0
        assert b.read(src-1,n+2)==b'Z'+plain+b'Z'
        count+=1
print(count,'seal/open pairs vs Python including 48 in-place, guards and ABI PASS')
