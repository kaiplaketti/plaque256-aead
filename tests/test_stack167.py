"""Measure library and packet stack writes on valid and rejected opens."""
import sys
import struct
from pathlib import Path
if not __debug__:
    raise RuntimeError("Enable assertions")
sys.argv = ["test", "build/m0"]
from test_m0 import Board, CTX, KEY, IV, AD, PT, CT, DST, TAG, WORK, PACKET
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ref.plaque256_ref import seal
key, iv = bytes(range(32)), bytes(range(12))
peaks = {}
count = 0
for image in ("library", "measured"):
    b = Board(Path("build/m0") / (image + ".elf"))
    routes = ["open", "open_work", "open_private", "fallback", "inplace"]
    if image == "library":
        routes.append("open_take")
    for n in (0, 1, 8, 15, 16, 31, 32, 33, 64, 65, 1024):
        plain = bytes((i % 251)+1 for i in range(n))
        for off in range(4):
            ad = bytes(range((0, 16, 32, 65)[off]))
            ct, tag = seal(key, iv, ad, plain)
            b.inputs(key, iv, plain, ad, off)
            for route in routes:
                out = (CT if route=="inplace" else WORK if route=="open_take" else DST)+off
                work = WORK+off if route=="open_work" else 0
                method = {"fallback":"open_work", "inplace":"open_private"}.get(route, route)
                args = (CTX, IV+off, AD+off, len(ad), CT+off, n, out, TAG+off)
                extra = (work, n if work else 0) if method=="open_work" else (n,) if method=="open_take" else ()
                b.write(PACKET, struct.pack("<11I", CTX, KEY+off, IV+off, AD+off, CT+off,
                                            out, TAG+off, len(ad), n, work, n if work else 0))
                for bad in (0, 1):
                    for fill in (0x5a, 0xa5):
                        b.write(CTX, b'Z'*105)
                        b.write(out, b'X'*(n+1))
                        if n:
                            b.write(CT+off, ct)
                        b.write(TAG+off, tag[:-1]+bytes([tag[-1]^bad]))
                        if image=="library":
                            assert b.call("plaque256_init", CTX, KEY+off, 0, 0)==0
                            rc=b.call("plaque256_"+method,*args,*extra,fill=fill)
                        else:
                            assert b.call("init", PACKET)==0
                            rc=b.call("open_msg" if method=="open" else method,PACKET,fill=fill)
                        expected = (0 if bad else out) if method=="open_take" else (0xffffffff if bad else 0)
                        assert rc==expected, (route,n,off,bad,rc)
                        assert b.read(out,n+1)==(bytes(n) if bad else plain)+b'X'
                        assert b.read(CTX+40,65)==bytes(64)+b'Z'
                        assert b.read(CTX,32)==key
                        size=b.watermark(fill)
                        peaks[image,route]=max(peaks.get((image,route),0),size)
                        assert 0 < size <= 168,(image,route,n,off,bad,size)
                        count+=1
for k,v in peaks.items():
    print(*k,v)
print(count,"calls PASS")
