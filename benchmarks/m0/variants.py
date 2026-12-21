from pathlib import Path
import sys
sys.path.insert(0,'examples/pico')
from build_image import build
for n in range(8):
 flags=['-DFAST_'+f for i,f in enumerate(['WIPE','SEED','INJECT']) if n&(1<<i)]
 build(Path(f'build/lab/{n}').resolve(),'arm-none-eabi-gcc',flags)
for n,option in [(8,'INJECT3'),(9,'INJECT_LOOP')]:
 build(Path(f'build/lab/{n}').resolve(),'arm-none-eabi-gcc',flags+['-D'+option])
build(Path('build/lab/10').resolve(),'arm-none-eabi-gcc',flags+['-DINJECT3','-DFAST_BUFFER_WIPE'])
