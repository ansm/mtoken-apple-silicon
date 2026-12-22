"""Hardware-free tests; does not send any APDU to a real card."""
import ctypes as C
import mmap, pathlib, platform, struct, sys, unittest
from transport import Adapter, ATR, CALLBACKS, ENTRY, EXPECTED_SHA, TABLE, ccid_response, make_patch

class FakePCSC:
    def __init__(self): self.present=True; self.sent=[]; self.closed=[]
    def readers(self): return [b"Longmai mToken CryptoIDA"] if self.present else []
    def open(self): return (77,1,ATR)
    def exchange(self,card,proto,data):
        assert (card,proto)==(77,1)
        self.sent.append(data)
        return b"\x90\x00"
    def close(self,card): self.closed.append(card)
    def dispose(self): pass

def frame(kind,data=b"",seq=0):
    return bytes([kind])+struct.pack("<I",len(data))+bytes([0,seq,0,0,0])+data

class Tests(unittest.TestCase):
    def test_ccid(self):
        self.assertEqual(ccid_response(frame(0x62),None,ATR)[10:],ATR)
        payload=b"\x00\x84\x00\x00\x08"
        self.assertEqual(ccid_response(frame(0x6f,payload,3),lambda p: b"\x90\x00" if p==payload else b"no",ATR),b"\x80\x02\x00\x00\x00\x00\x03\0\0\0\x90\x00")
        for bad in [b"",frame(0xff),frame(0x6f,b"\x00"),frame(0x62,b"x"),frame(0x6f,payload)[:-1]]:
            with self.assertRaises(ValueError): ccid_response(bad,lambda p:b"\x90\x00",ATR)
    def test_hash_reject(self):
        with self.assertRaises(ValueError): make_patch(b"wrong")
    def test_hooks(self):
        if platform.machine() not in ("x86_64","AMD64") or sys.platform!="linux": self.skipTest("x86-64 Linux trampoline test")
        # Test the generated instructions in isolation, not the vendor's original code.
        m=mmap.mmap(-1,0xc0000,prot=mmap.PROT_READ|mmap.PROT_WRITE|mmap.PROT_EXEC)
        base=C.addressof(C.c_char.from_buffer(m))
        class Lib: C_Initialize=C.c_void_p(base+0x40c0)
        pcsc=FakePCSC(); a=Adapter(Lib(),pcsc)
        for name in CALLBACKS:
            off=ENTRY[name]; target=TABLE+8*CALLBACKS.index(name)
            m[off:off+6]=b"\xff\x25"+struct.pack("<i",target-(off+6))
        def fn(name,restype,*args): return C.CFUNCTYPE(restype,*args)(base+ENTRY[name])
        P=C.c_void_p; I=C.c_int; PP=C.POINTER(P)
        lst=fn("get_device_list",C.c_ssize_t,P,PP); free=fn("free_device_list",None,P,I)
        out=P(); self.assertEqual(lst(None,C.byref(out)),1); self.assertEqual(P.from_address(out.value).value,0x100)
        free(out,1); self.assertFalse(a.lists)
        pcsc.present=False; self.assertEqual(lst(None,C.byref(out)),0); self.assertIsNone(P.from_address(out.value).value); free(out,1)
        pcsc.present=True
        desc=C.create_string_buffer(18); self.assertEqual(fn("get_device_descriptor",I,P,P)(0x100,desc),0)
        self.assertEqual(struct.unpack_from("<HH",desc.raw,8),(0x055c,0x0223))
        config=P(); self.assertEqual(fn("get_active_config_descriptor",I,P,PP)(0x100,C.byref(config)),0)
        self.assertEqual(C.c_uint8.from_address(config.value+4).value,1)
        interface=P.from_address(config.value+16).value; alt=P.from_address(interface).value
        self.assertEqual(C.c_uint8.from_address(alt+5).value,11)
        h=P(); self.assertEqual(fn("open",I,P,PP)(0x100,C.byref(h)),0)
        bulk=fn("bulk_transfer",I,P,C.c_uint8,P,I,C.POINTER(I),C.c_uint32)
        def send(data):
            n=I(); b=C.create_string_buffer(data); rv=bulk(h,2,b,len(data),C.byref(n),1000)
            return rv,n.value
        def receive():
            n=I(); b=C.create_string_buffer(2048); rv=bulk(h,0x82,b,len(b),C.byref(n),1000)
            return rv,b.raw[:n.value]
        self.assertEqual(send(frame(0x62)),(0,10)); self.assertEqual(receive()[1][10:],ATR)
        raw=b"\x00\x84\x00\x00\x08"; self.assertEqual(send(frame(0x6f,raw)),(0,15))
        self.assertEqual(receive(),(0,b"\x80\x02\0\0\0\0\0\0\0\0\x90\x00"))
        self.assertEqual(pcsc.sent,[raw]); self.assertEqual(send(frame(0xff))[0],-1)
        self.assertEqual(receive()[0],-1); self.assertEqual(fn("reset_device",I,P)(h),-12)
        fn("close",None,P)(h); self.assertEqual(pcsc.closed,[77]); a.dispose()
        m.close()

if __name__=="__main__": unittest.main(verbosity=2)
