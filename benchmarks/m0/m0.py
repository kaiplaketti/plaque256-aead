"""Cortex-M0 execution with cached basic-block instruction/cycle accounting.

Cycle numbers are sums of Arm DDI0432C zero-wait instruction timings. They are
not wall-clock emulator times or measurements from physical hardware.
"""
from collections import Counter
import hashlib
from pathlib import Path
import struct
import sys


class CortexM0:
    RAM=0x20000000
    SP=0x2001F000
    STOP=0x30000000

    def __init__(self,path,dependencies):
        sys.path.insert(0,str(Path(dependencies).resolve()))
        import unicorn as u
        import unicorn.arm_const as ar
        import capstone as cs
        from elftools.elf.elffile import ELFFile
        self.u=u;self.ar=ar
        self.cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB|u.UC_MODE_MCLASS)
        self.cpu.ctl_set_cpu_model(ar.UC_CPU_ARM_CORTEX_M0)
        self.dis=cs.Cs(cs.CS_ARCH_ARM,cs.CS_MODE_THUMB|cs.CS_MODE_MCLASS)
        self.cache={};self.counts=Counter()
        with Path(path).open('rb') as f:
            elf=ELFFile(f);segments=[s for s in elf.iter_segments() if s.header.p_type=='PT_LOAD']
            pages={p for s in segments for p in range(s.header.p_vaddr&~4095,(s.header.p_vaddr+s.header.p_memsz+4095)&~4095,4096)}
            for p in sorted(pages):self.cpu.mem_map(p,4096)
            for s in segments:self.cpu.mem_write(s.header.p_vaddr,s.data())
            self.symbols={s.name:(s.entry.st_value,s.entry.st_size) for s in elf.get_section_by_name('.symtab').iter_symbols()}
            self.flash_bytes=sum(s.header.sh_size for s in elf.iter_sections()
                                 if s.header.sh_flags&2 and not s.header.sh_flags&1)
            self.static_ram_bytes=sum(s.header.sh_size for s in elf.iter_sections()
                                      if s.header.sh_flags&2 and s.header.sh_flags&1)
        self.cpu.mem_map(self.RAM,0x20000);self.cpu.mem_map(self.STOP,4096)
        self.metadata=None
        if 'lab_metadata' in self.symbols:
            self.metadata=list(struct.unpack('<6I',self.cpu.mem_read(self.symbols['lab_metadata'][0],24)))
            assert self.metadata[0]==0x43505834 and self.metadata[5]==36
        self.cpu.hook_add(u.UC_HOOK_BLOCK,self._hook)

    @staticmethod
    def _cost(op,size,mnemonic):
        if size==4:
            if mnemonic=='bl':return 4,4,'call'
            raise ValueError(('Unsupported 32-bit instruction',hex(op),mnemonic))
        if op&0xf000==0xd000 and ((op>>8)&15)<14:return 1,1,'conditional'
        if op&0xfe00==0xb400:
            n=(op&255).bit_count()+((op>>8)&1);return 1+n,1+n,'push'
        if op&0xfe00==0xbc00:
            n=(op&255).bit_count()+((op>>8)&1);v=(4 if op&256 else 1)+n
            return v,v,'pop_return' if op&256 else 'pop'
        if op&0xf000==0xc000:
            v=1+(op&255).bit_count();return v,v,'multiple_memory'
        if op&0xf800==0x4800:return 2,2,'literal_load'
        if 0x5000<=op<0xa000:return 2,2,'memory'
        if op&0xff00==0x4700:return 3,3,'branch_exchange'
        if op&0xf800==0xe000:return 3,3,'branch'
        if op&0xffc0==0x4340:return 1,32,'multiply'
        if 0<=op<0x4700:
            if (op&0xfc00)==0x4400 and ((op&7)|((op>>4)&8))==15:return 3,3,'PC_operation'
            return 1,1,'alu'
        if 0xa000<=op<0xb100 or op&0xff00 in (0xb200,0xba00) or op==0xbf00:return 1,1,'alu'
        raise ValueError(('Unsupported instruction',hex(op),mnemonic))

    def _decode(self,address,size):
        raw=bytes(self.cpu.mem_read(address,size));items=list(self.dis.disasm(raw,address))
        assert sum(i.size for i in items)==size
        c1=c32=delta=minimum=0;conditional=None;classes=Counter()
        for index,i in enumerate(items):
            op=int.from_bytes(i.bytes[:2],'little');a,b,kind=self._cost(op,i.size,i.mnemonic)
            c1+=a;c32+=b;classes[kind]+=1
            if kind=='conditional':
                assert index==len(items)-1
                off=((op&255)^128)-128;target=i.address+4+2*off
                assert target!=i.address+i.size
                conditional=i.address+i.size
            if op&0xfe00==0xb400:delta-=4*((op&255).bit_count()+((op>>8)&1))
            elif op&0xfe00==0xbc00:delta+=4*((op&255).bit_count()+((op>>8)&1))
            elif op&0xff00==0xb000:delta+=(-1 if op&128 else 1)*4*(op&127)
            elif i.mnemonic in ('mov','add','sub') and i.op_str.startswith('sp,'):
                raise ValueError(('Unsupported dynamic SP change',i.mnemonic,i.op_str))
            minimum=min(minimum,delta)
        return len(items),c1,c32,minimum,conditional,classes

    def _hook(self,cpu,address,size,_):
        state=self.state
        self.path.update(struct.pack('<II',address,size))
        if state['pending'] is not None and address!=state['pending']:
            state['cycles1']+=2;state['cycles32']+=2
        key=(address,size)
        if key not in self.cache:self.cache[key]=self._decode(address,size)
        n,c1,c32,minimum,conditional,classes=self.cache[key]
        state['instructions']+=n;state['cycles1']+=c1;state['cycles32']+=c32
        state['min_sp']=min(state['min_sp'],cpu.reg_read(self.ar.UC_ARM_REG_SP)+minimum)
        state['pending']=conditional;self.counts[key]+=1
        for kind,count in classes.items():state['classes'][kind]+=count

    def write(self,address,data):self.cpu.mem_write(address,bytes(data))
    def read(self,address,size):return bytes(self.cpu.mem_read(address,size))

    def call(self,name,r0):
        ar=self.ar;self.state={'instructions':0,'cycles1':0,'cycles32':0,
                              'min_sp':self.SP,'pending':None,'classes':Counter()}
        self.counts.clear()
        self.path=hashlib.sha256()
        self.cpu.reg_write(ar.UC_ARM_REG_R0,r0);self.cpu.reg_write(ar.UC_ARM_REG_SP,self.SP)
        self.cpu.reg_write(ar.UC_ARM_REG_LR,self.STOP|1);self.cpu.reg_write(ar.UC_ARM_REG_XPSR,1<<24)
        self.cpu.emu_start(self.symbols[name][0],self.STOP,count=100000000)
        assert self.cpu.reg_read(ar.UC_ARM_REG_PC)==self.STOP,('did not return',name)
        assert self.cpu.reg_read(ar.UC_ARM_REG_SP)==self.SP
        if self.state['pending'] is not None and self.STOP!=self.state['pending']:
            self.state['cycles1']+=2;self.state['cycles32']+=2
        return {'instructions':self.state['instructions'],
                'control_flow_sha256':self.path.hexdigest(),
                'zero_wait_cycles_mul1':self.state['cycles1'],
                'zero_wait_cycles_mul32':self.state['cycles32'],
                'max_stack_bytes':self.SP-self.state['min_sp'],
                'instruction_classes':dict(self.state['classes'])}
