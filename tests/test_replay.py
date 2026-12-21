"""Trace default open stores relative to the return from tag verification."""
from pathlib import Path
import sys
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ref.plaque256_ref import seal
sys.argv=['test','build/m0']
from test_m0 import Board, KEY, CTX, IV, AD, PT, CT, TAG
if not __debug__: raise RuntimeError("Enable assertions")
b=Board(Path('build/m0/library.elf'))
finish=b.fn['plaque256_finish'] & ~1
perms={b.fn[name]&~1 for name in ('map119','plaque_block')}
def trace(cpu,pc,size,case):
    if pc in perms: case['calls']+=1
    if pc==finish: case['ret']=cpu.reg_read(UC_ARM_REG_LR)&~1
    if pc==case.get('ret'):
        case['result']=cpu.reg_read(UC_ARM_REG_R0)
        del case['ret']
def watch(cpu,kind,addr,size,value,case):
    assert case.get('result')==0 or (case.get('result')==0xffffffff and value==0)
    case['writes']+=size
case={}
b.cpu.hook_add(UC_HOOK_CODE,trace,case)
key=bytes(range(32))
iv=bytes(range(12))
count=0
for an in [0,16,32,65]:
    ad=bytes(range(an))
    for n in [1,8,31,32,33,63,64,65,1024]:
        pt=bytes((i%251)+1 for i in range(n))
        ct,tag=seal(key,iv,ad,pt)
        for offset in (0,1):
            for dst in (CT+offset,PT+offset):
                for bad in (0,1):
                    case.clear()
                    case.update(calls=0,writes=0)
                    b.inputs(key,iv,ct,ad,offset)
                    b.write(TAG,tag[:-1]+bytes([tag[-1]^bad]))
                    assert b.call('plaque256_init',CTX,KEY+offset,0,0)==0
                    h=b.cpu.hook_add(UC_HOOK_MEM_WRITE,watch,case,begin=dst,end=dst+n-1)
                    rc=b.call('plaque256_open',CTX,IV+offset,AD+offset,an,PT+offset,n,dst,TAG)
                    b.cpu.hook_del(h)
                    assert rc==case['result']==(0xffffffff if bad else 0)
                    assert case['writes']==n and b.read(dst,n)==(bytes(n) if bad else pt)
                    assert case['calls']==5+an//32+n//32+(0 if bad else (n-1)//32),case
                    count+=1
print(count,'open traces: tag return before output, failure wipe, permutation counts PASS')
