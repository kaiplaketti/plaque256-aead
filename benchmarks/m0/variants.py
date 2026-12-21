from pathlib import Path
import sys
sys.path.insert(0,'examples/pico')
from build_image import build
flags=['-D'+x for x in 'FAST_WIPE FAST_SEED FAST_INJECT INJECT3 FAST_BUFFER_WIPE BLOCK_ASM BLOCK_JOIN BLOCK_QUAD BLOCK_KEEP'.split()]
for n,opts in enumerate([[],["-DSAVE_STATE"],["-DSAVE_STATE","-DSHORT_REPLAY"],["-DSAVE_STATE","-DSHORT_REPLAY","-DWORD_TAIL"]]):
 build(Path(f'build/lab/{n}').resolve(),'arm-none-eabi-gcc',flags+opts)
