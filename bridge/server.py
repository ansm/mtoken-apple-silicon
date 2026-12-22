"""Local PKCS#11 RPC service. The proven PC/SC transport is unchanged."""
import argparse, ctypes as C, os, pathlib, platform, signal, socket, stat, struct, sys, tempfile, subprocess
from transport import Adapter, PCSC, create_local_copy, EXPECTED_SHA
import hashlib
U=C.c_ulong; P=C.c_void_p; UP=C.POINTER(U)
MAX=8*1024*1024; MAGIC=0x4d544f4b00000001
OK=0; GENERAL=5; ARG=7; UNSUP=0x54; SMALL=0x150; SENSITIVE=0x11; INVALID=0x12
ALL=(1<<64)-1
# Only non-destructive signing, discovery, digest and random functions exposed.
SIGN={1,0x40,0x41,0x42}
DIGEST={0x250,0x260,0x270}
class Attr(C.Structure):
    _fields_=[("type",U),("value",P),("length",U)]
class Mech(C.Structure):
    _fields_=[("type",U),("param",P),("length",U)]
def pack(*a): return struct.pack("<"+"Q"*len(a),*a)
class Read:
    def __init__(self,b): self.b=b; self.i=0
    def take(self,n):
        if n>MAX or n>len(self.b)-self.i: raise ValueError("frame length")
        v=self.b[self.i:self.i+n]; self.i+=n; return v
    def u(self): return struct.unpack("<Q",self.take(8))[0]
    def blob(self,nmax=MAX):
        n=self.u()
        if n>nmax: raise ValueError("blob limit")
        return self.take(n)
    def end(self):
        if self.i!=len(self.b): raise ValueError("trailing bytes")
def bounded(n,limit):
    if n>limit: raise ValueError("limit")
    return n
def func(lib,name,args):
    f=getattr(lib,"C_"+name,None)
    if f is None: return lambda *a: UNSUP
    f.argtypes=args; f.restype=U; return f
class Engine:
    def __init__(self,lib):
        self.lib=lib; self.initialized=False; self.failed_pin=False; self.sig_sizes={}
    def f(self,name,args,*values):
        return int(func(self.lib,name,args)(*values))
    def fixed(self,name,args,size):
        # sizes are from public PKCS#11 ABI, fixed on LP64; extra allocation
        # protects against unexpected legacy struct differences.
        bounded(size,1024); b=C.create_string_buffer(4096)
        rv=self.f(name,[U]*len(args)+[P],*args,b)
        return rv,b.raw[:size] if rv==OK else b""
    def attr_class(self,s,o):
        v=U(); a=Attr(0,C.cast(C.byref(v),P),C.sizeof(v))
        rv=self.f("GetAttributeValue",[U,U,P,U],s,o,C.byref(a),1)
        return v.value if rv==OK and a.length==8 else None
    def process(self,op,r):
        if op==1:
            if r.u()!=MAGIC: return ARG,b""
            r.end()
            if self.initialized: return 0x191,b""
            rv=self.f("Initialize",[P],None)
            self.initialized=rv==OK
            return rv,b""
        if not self.initialized: return 0x190,b""
        if op==2:
            r.end(); self.cleanup(); return OK,b""
        if op in (3,5,6,8,12):
            name,nargs,size={3:("GetInfo",0,88),5:("GetSlotInfo",1,112),6:("GetTokenInfo",1,208),
                            8:("GetMechanismInfo",2,24),12:("GetSessionInfo",1,32)}[op]
            args=[r.u() for _ in range(nargs)]; n=r.u(); r.end()
            if n!=size: return ARG,b""
            if op==8 and args[1] not in SIGN|DIGEST: return 0x70,b""
            return self.fixed(name,args,n)
        if op in (4,7):
            arg=r.u(); cap=r.u(); r.end()
            name="GetSlotList" if op==4 else "GetMechanismList"
            typ=C.c_ubyte if op==4 else U
            if op==4 and arg not in (0,1): return ARG,b""
            n=U(); rv=self.f(name,[typ,UP,UP],arg,None,C.byref(n))
            if rv!=OK: return rv,pack(0)
            bounded(n.value,4096); arr=(U*n.value)()
            if n.value:
                rv=self.f(name,[typ,UP,UP],arg,arr,C.byref(n))
                if rv!=OK: return rv,pack(n.value)
                bounded(n.value,len(arr))
            vals=list(arr)[:n.value]
            if op==7: vals=[v for v in vals if v in SIGN|DIGEST]
            n=len(vals)
            if cap==ALL: return OK,pack(n)
            if cap<n: return SMALL,pack(n)
            return OK,pack(n,*vals)
        if op==9:
            slot,flags=r.u(),r.u(); r.end()
            # Session may request RW, but no write API is exposed; use vendor flags.
            h=U(); rv=self.f("OpenSession",[U,U,P,P,UP],slot,flags,None,None,C.byref(h))
            return rv,pack(h.value)
        if op in (10,11,14,17):
            h=r.u(); r.end()
            if op==10: self.sig_sizes.pop(h,None)
            elif op in (11,14): self.sig_sizes.clear()
            return self.f({10:"CloseSession",11:"CloseAllSessions",14:"Logout",17:"FindObjectsFinal"}[op],[U],h),b""
        if op==13:
            s,t=r.u(),r.u(); pin=r.blob(128); r.end()
            if t!=1 or not pin: return ARG,b"" # user only; never SO/context-specific PIN
            if self.failed_pin: return 0xa0,b"" # no repeated wrong-PIN attempts in same connection
            b=C.create_string_buffer(pin)
            try: rv=self.f("Login",[U,U,P,U],s,t,b,len(pin))
            finally: C.memset(b,0,len(b))
            if rv not in (0,0x100): self.failed_pin=True
            return rv,b""
        if op==15:
            s=r.u(); n=bounded(r.u(),128); a=(Attr*n)(); keep=[]
            for i in range(n):
                t=r.u(); v=r.blob(65536)
                if t & 0x40000000: return UNSUP,b""
                b=C.create_string_buffer(v); keep.append(b); a[i]=Attr(t,C.cast(b,P),len(v))
            r.end()
            return self.f("FindObjectsInit",[U,P,U],s,a,n),b""
        if op==16:
            s=r.u(); cap=bounded(r.u(),4096); r.end()
            if not cap: return ARG,b""
            arr=(U*cap)(); n=U()
            rv=self.f("FindObjects",[U,UP,U,UP],s,arr,cap,C.byref(n))
            if rv!=OK: return rv,pack(0)
            bounded(n.value,cap); return rv,pack(n.value,*list(arr)[:n.value])
        if op==18:
            s,o=r.u(),r.u(); count=bounded(r.u(),128); req=[(r.u(),r.u()) for _ in range(count)]; r.end()
            # Never request private key values or RSA private parameters from the vendor.
            cl=None; a=[]; keep=[]; resp=[]; overall=OK
            for t,cap in req:
                if t & 0x40000000 or t in (0x123,0x124,0x125,0x126,0x127,0x128,0x129):
                    resp.append(pack(ALL,0)); overall=SENSITIVE; continue
                if t==0x11:
                    if cl is None: cl=self.attr_class(s,o)
                    if cl not in (1,2): resp.append(pack(ALL,0)); overall=SENSITIVE; continue
                if cap!=ALL: bounded(cap,1024*1024)
                b=C.create_string_buffer(max(1,cap)) if cap!=ALL else None
                at=Attr(t,C.cast(b,P) if b is not None else None,cap if cap!=ALL else 0)
                rv=self.f("GetAttributeValue",[U,U,P,U],s,o,C.byref(at),1)
                if rv not in (OK,SMALL,SENSITIVE,INVALID):
                    return rv,b""
                if rv!=OK: overall=rv
                n=at.length
                v=b.raw[:n] if rv==OK and b is not None and n<=cap and n!=ALL else b""
                resp.append(pack(n,len(v))+v)
            return overall,b"".join(resp)
        if op==19:
            s,o=r.u(),r.u(); r.end(); v=U()
            rv=self.f("GetObjectSize",[U,U,UP],s,o,C.byref(v))
            return rv,pack(v.value)
        if op in (20,24):
            s,typ=r.u(),r.u(); param=r.blob(256)
            key=r.u() if op==20 else None; r.end()
            if param or typ not in (SIGN if op==20 else DIGEST): return 0x70,b""
            m=Mech(typ,None,0)
            if op==20:
                # A signing operation must reference a private key, never a secret-key MAC.
                if self.attr_class(s,key)!=3: return 0x60,b""
                # Query public modulus length/bits, not private key material.
                self.sig_sizes.pop(s,None)
                bits=U(); at=Attr(0x121,C.cast(C.byref(bits),P),8)
                rv=self.f("GetAttributeValue",[U,U,P,U],s,key,C.byref(at),1)
                keylen=(bits.value+7)//8 if rv==OK and at.length==8 and 1024<=bits.value<=8192 else 0
                if not keylen:
                    at=Attr(0x120,None,0)
                    rv=self.f("GetAttributeValue",[U,U,P,U],s,key,C.byref(at),1)
                    if rv==OK and 128<=at.length<=1024: keylen=at.length
                rv=self.f("SignInit",[U,P,U],s,C.byref(m),key)
                if rv==OK and keylen: self.sig_sizes[s]=keylen
                return rv,b""
            return self.f("DigestInit",[U,P],s,C.byref(m)),b""
        if op in (21,23,25,27):
            s=r.u(); data=r.blob() if op in (21,25) else None; cap=r.u(); r.end()
            if cap!=ALL: bounded(cap,65536)
            if op in (21,23) and s in self.sig_sizes:
                k=self.sig_sizes[s]
                if cap==ALL: return OK,pack(k,0)
                if cap<k: return SMALL,pack(k,0)
            n=U(0 if cap==ALL else cap)
            b=C.create_string_buffer(max(1,cap)) if cap!=ALL else None
            names={21:"Sign",23:"SignFinal",25:"Digest",27:"DigestFinal"}
            if data is None: rv=self.f(names[op],[U,P,UP],s,b,C.byref(n))
            else: rv=self.f(names[op],[U,P,U,P,UP],s,data,len(data),b,C.byref(n))
            v=b.raw[:n.value] if rv==OK and b is not None and n.value<=cap else b""
            if op in (21,23) and rv==OK and b is not None: self.sig_sizes.pop(s,None)
            return rv,pack(n.value,len(v))+v
        if op in (22,26):
            s=r.u(); data=r.blob(); r.end()
            return self.f("SignUpdate" if op==22 else "DigestUpdate",[U,P,U],s,data,len(data)),b""
        if op==28:
            s=r.u(); n=bounded(r.u(),65536); r.end(); b=C.create_string_buffer(max(1,n))
            rv=self.f("GenerateRandom",[U,P,U],s,b,n)
            return rv,b.raw[:n] if rv==OK else b""
        return UNSUP,b""
    def cleanup(self):
        if self.initialized:
            self.f("Finalize",[P],None); self.initialized=False

def exact(sock,n):
    b=bytearray()
    while len(b)<n:
        part=sock.recv(n-len(b))
        if not part: return None
        b+=part
    return bytes(b)
def serve_connection(conn,engine):
    conn.settimeout(None)
    while True:
        h=exact(conn,8)
        if h is None: break
        n=struct.unpack("<Q",h)[0]
        if not 8<=n<=MAX: break
        raw=exact(conn,n)
        if raw is None: break
        r=Read(raw); op=r.u()
        try: rv,data=engine.process(op,r)
        except Exception: rv,data=GENERAL,b""
        if len(data)>MAX-8: rv,data=GENERAL,b""
        # Only operation names/return codes are ever printed, never payloads/PINs.
        print(f"PKCS#11 op={op} rv=0x{rv:x}",flush=True)
        conn.sendall(pack(len(data)+8,rv)+data)
        if op==2: break
def actual(conn,original):
    with tempfile.TemporaryDirectory(prefix="mtoken-adobe-") as td:
        filename=create_local_copy(original,pathlib.Path(td)/"cryptoid_pcsc.dylib")
        pcsc=PCSC(); lib=C.CDLL(str(filename)); adapter=Adapter(lib,pcsc); engine=Engine(lib)
        try: serve_connection(conn,engine)
        finally:
            engine.cleanup(); adapter.dispose()

def worker_command():
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, str(pathlib.Path(__file__).resolve())]

def same_user(conn):
    # Darwin getpeereid; never accept a different local user.
    libc=C.CDLL(None, use_errno=True)
    uid=C.c_uint32(); gid=C.c_uint32()
    getpeer=libc.getpeereid
    getpeer.argtypes=[C.c_int,C.POINTER(C.c_uint32),C.POINTER(C.c_uint32)]
    getpeer.restype=C.c_int
    return getpeer(conn.fileno(),C.byref(uid),C.byref(gid))==0 and uid.value==os.getuid()

def serve(original, parent_pid):
    folder=pathlib.Path(f"/tmp/sovereign-token-{os.getuid()}")
    try: folder.mkdir(mode=0o700)
    except FileExistsError: pass
    st=folder.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
        raise SystemExit("Unsafe socket directory")
    path=folder/"bridge.sock"
    import fcntl
    fd=os.open(folder/"server.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: raise SystemExit("Service already running")
    def stop(*_): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)
    def parent_alive():
        if parent_pid is None: return True
        # A directly launched, onedir frozen worker retains the UI as its parent.
        return os.getppid()==parent_pid
    if path.exists() or path.is_symlink():
        st=path.lstat()
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid!=os.getuid(): raise SystemExit("Unsafe socket path")
        path.unlink()
    child=None
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        listener.bind(str(path)); os.chmod(path,0o600); listener.listen(4)
        listener.settimeout(0.4)
        print("STATUS READY",flush=True)
        try:
            while parent_alive():
                if child is not None and child.poll() is not None:
                    child=None
                    print("STATUS IDLE",flush=True)
                try: conn,_=listener.accept()
                except socket.timeout: continue
                with conn:
                    if not same_user(conn): continue
                    if child is not None and child.poll() is None:
                        try: child.wait(timeout=0.3)
                        except subprocess.TimeoutExpired: continue
                    child=subprocess.Popen(worker_command()+[
                        "--library",str(original.resolve()),"--child-fd",str(conn.fileno())],
                        pass_fds=(conn.fileno(),))
                    print("STATUS BUSY",flush=True)
        except KeyboardInterrupt: pass
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try: child.wait(timeout=5)
                except subprocess.TimeoutExpired: child.kill(); child.wait()
            path.unlink(missing_ok=True); os.close(fd)
            print("STATUS STOPPED",flush=True)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--library",type=pathlib.Path)
    p.add_argument("--child-fd",type=int,default=None,help=argparse.SUPPRESS)
    p.add_argument("--parent-pid",type=int)
    p.add_argument("--import-driver",type=pathlib.Path)
    p.add_argument("--rosetta-probe",action="store_true")
    args=p.parse_args()
    if sys.platform!="darwin" or platform.machine()!="x86_64":
        raise SystemExit("The vendor worker requires Intel execution on macOS.")
    if args.rosetta_probe: print("ROSETTA OK",flush=True); return
    if not args.library: p.error("--library required")
    os.umask(0o077)
    if args.import_driver:
        from import_driver import install
        try: install(args.import_driver,args.library)
        except Exception as e:
            # Messages are local file/format errors; no token or PIN data.
            print("IMPORT FAILED:",str(e),flush=True); sys.exit(2)
        print("IMPORT OK",flush=True); return
    if not args.library.is_file(): raise SystemExit("No compatible vendor library imported.")
    if hashlib.sha256(args.library.read_bytes()).hexdigest()!=EXPECTED_SHA:
        raise SystemExit("Incorrect original library SHA-256")
    if args.child_fd is not None:
        def stop_child(*_): raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop_child)
        signal.signal(signal.SIGINT,stop_child)
        try:
            with socket.socket(fileno=args.child_fd) as conn: actual(conn,args.library)
        except KeyboardInterrupt: pass
        except Exception:
            print("WORKER ERROR",flush=True); sys.exit(3)
        return
    serve(args.library,args.parent_pid)
if __name__=="__main__": main()
