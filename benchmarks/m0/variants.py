from pathlib import Path
import sys
sys.path.insert(0,'examples/pico')
from build_image import build
flags=['-D'+x for x in 'FAST_WIPE FAST_SEED FAST_INJECT INJECT3 FAST_BUFFER_WIPE'.split()]
for n,opts in enumerate([[],['-DBLOCK_ASM'],['-DBLOCK_ASM','-DBLOCK_JOIN'],['-DBLOCK_ASM','-DBLOCK_JOIN','-DBLOCK_QUAD'],['-DBLOCK_ASM','-DBLOCK_JOIN','-DBLOCK_QUAD','-DBLOCK_KEEP']]):
 build(Path(f'build/lab/{n}').resolve(),'arm-none-eabi-gcc',flags+opts)
