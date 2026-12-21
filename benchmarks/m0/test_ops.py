from pathlib import Path
import sys
sys.argv = ['test', 'build/m0']
sys.path.insert(0,'tests')
from test_m0 import Board, KEY, IV, DST
import m0, unicorn.arm_const as ar
if not __debug__: raise RuntimeError("Enable assertions")
b = Board(Path('build/m0/library.elf'))
key = bytes(range(32))
iv = bytes(range(32,44))
b.write(KEY,key)
for off in range(4):
    b.write(IV+off,iv)
    b.write(DST-1,b'Z'*66)
    b.call('plaque_seed',DST,KEY,IV+off)
    prefix = b'J7077-v2'+bytes(8)+iv+bytes(4)
    for name,value in [('seed',prefix+key),('plaque_inject',prefix+bytes(32)),('plaque_wipe64',bytes(64))]:
        if name != 'seed': b.call(name,DST,KEY)
        assert b.read(DST-1,66)==b'Z'+value+b'Z',name
    for n in [*range(129),255,256,1024]:
        p=DST+off
        b.write(p-1,b'Z'*(n+2))
        b.call('plaque_wipe_buffer',p,n)
        assert b.read(p-1,n+2)==b'Z'+bytes(n)+b'Z',(n,off)
print("PASS: seed/inject/wipe64, 528 buffer wipes, guards and ABI")
for i in [0,10]:
    m=m0.CortexM0(Path(f'build/lab/{i}/measured.elf'),'.')
    s,k,v=[m.RAM+j*4096 for j in (1,2,3)]
    for f in ['wipe','seed','inject','plaque256_finish']:
        fn=({'wipe':'plaque_wipe64','seed':'plaque_seed','inject':'plaque_inject'}.get(f,f) if i else f)
        for j,x in enumerate([64 if f=='wipe' else k,v,0],1):
            m.cpu.reg_write(ar.UC_ARM_REG_R0+j,x)
        print(i,fn,m.call(fn,s)['zero_wait_cycles_mul1'])
