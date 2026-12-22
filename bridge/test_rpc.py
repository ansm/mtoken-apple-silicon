"""Linux ABI/RPC integration test using a fake PKCS#11 provider (no actual signing)."""
import ctypes as C, os, pathlib, socket, subprocess, tempfile, threading, unittest
from server import Engine,serve_connection, Attr,Mech
U=C.c_ulong; P=C.c_void_p; UP=C.POINTER(U)
ROOT=pathlib.Path(__file__).resolve().parent
class TestRPC(unittest.TestCase):
 def test_end_to_end(self):
    with tempfile.TemporaryDirectory() as td:
        proxy=pathlib.Path(td)/"proxy.so"; vendor=pathlib.Path(td)/"vendor.so"
        for src,out in [("proxy.c",proxy),("mock_vendor.c",vendor)]:
            subprocess.run(["cc","-shared","-fPIC","-O2","-pthread",*(["-DMTOKEN_TEST_PIPE"] if src=="proxy.c" else []),str(ROOT/src),"-o",str(out)],check=True)
        server_read,client_write=os.pipe(); client_read,server_write=os.pipe()
        class Pipe:
            def settimeout(self,_): pass
            def recv(self,n):return os.read(server_read,n)
            def sendall(self,b):
                while b: b=b[os.write(server_write,b):]
        try:
            def service():
                e=Engine(C.CDLL(str(vendor)))
                try: serve_connection(Pipe(),e)
                finally:e.cleanup();os.close(server_read);os.close(server_write)
            t=threading.Thread(target=service,daemon=True);t.start()
            l=C.CDLL(str(proxy))
            l.mtoken_test_pipe(client_read,client_write)
            def f(name,args):
                m=getattr(l,"C_"+name);m.restype=U;m.argtypes=args;return m
            def ok(rv): self.assertEqual(rv,0)
            ptr=P();ok(f("GetFunctionList",[C.POINTER(P)])(C.byref(ptr)));self.assertTrue(ptr.value)
            ok(f("Initialize",[P])(None))
            info=C.create_string_buffer(88);ok(f("GetInfo",[P])(info))
            slots=f("GetSlotList",[C.c_ubyte,UP,UP]);n=U();ok(slots(1,None,C.byref(n)));self.assertEqual(n.value,1)
            a=(U*1)();ok(slots(1,a,C.byref(n)));self.assertEqual(a[0],0)
            mechs=f("GetMechanismList",[U,UP,UP]);ok(mechs(0,None,C.byref(n)));self.assertEqual(n.value,2)
            a=(U*2)();ok(mechs(0,a,C.byref(n)));self.assertEqual(list(a),[1,0x40])
            session=U();ok(f("OpenSession",[U,U,P,P,UP])(0,4,None,None,C.byref(session)));h=session.value
            a=Attr(0x11,None,0);g=f("GetAttributeValue",[U,U,P,U])
            ok(g(h,8,C.byref(a),1));self.assertEqual(a.length,8)
            b=C.create_string_buffer(8);a.value=C.cast(b,P);ok(g(h,8,C.byref(a),1));self.assertEqual(b.raw,b"mockcert")
            # Secret attribute must be rejected before vendor function sees it.
            a=Attr(0x11,None,0);self.assertEqual(g(h,9,C.byref(a),1),0x11);self.assertEqual(a.length,2**64-1)
            ok(f("Login",[U,U,P,U])(h,1,b"test",4))
            m=Mech(1,None,0);ok(f("SignInit",[U,P,U])(h,C.byref(m),9))
            sign=f("Sign",[U,P,U,P,UP]);n=U()
            ok(sign(h,b"data",4,None,C.byref(n)));self.assertEqual(n.value,256)
            b=C.create_string_buffer(10);n=U(10);self.assertEqual(sign(h,b"data",4,b,C.byref(n)),0x150);self.assertEqual(n.value,256)
            b=C.create_string_buffer(256);ok(sign(h,b"data",4,b,C.byref(n)));self.assertEqual(b.raw,b"B"*256)
            self.assertEqual(f("InitToken",[U,P,U,P])(0,None,0,None),0x54)
            ok(f("Logout",[U])(h));ok(f("CloseSession",[U])(h));ok(f("Finalize",[P])(None))
            t.join(2);self.assertFalse(t.is_alive())
        finally:
            pass
if __name__=="__main__":unittest.main(verbosity=2)
