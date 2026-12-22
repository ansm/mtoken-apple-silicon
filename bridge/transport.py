"""Version-locked CryptoIDA 2020 transport adapter. Never constructs card APDUs."""
import ctypes as C
import hashlib, os, pathlib, struct, subprocess, threading

EXPECTED_SHA = "e97c0e6edaa0df1e9fe3414a93bdc70c106a5afd917f5d3fc6d279bca35bc1a9"
ATR = bytes.fromhex("3b9f118131fe9f006a6d546f6b656e2d5000058190006a")
READER = b"Longmai mToken CryptoIDA"
# Statically linked libusb function entry points, confirmed for this exact binary.
# Use obsolete libusb data (three 64-byte pthread mutex/condition objects) for
# the pointer table. No executable memory is written at runtime.
TABLE = 0xab258
ENTRY = {"init":0x81150, "exit":0x814b0, "has_capability":0x7fbe0,
         "get_device_list":0x7fed0, "free_device_list":0x80090,
         "get_device_descriptor":0x81ce0, "get_device_address":0x802c0,
         "get_active_config_descriptor":0x81d40, "get_config_descriptor":0x82900,
         "free_config_descriptor":0x82c00, "open":0x80620, "close":0x808a0,
         "kernel_driver_active":0x80fc0, "detach_kernel_driver":0x81030,
         "claim_interface":0x80d10, "release_interface":0x80db0,
         "bulk_transfer":0x853c0, "reset_device":0x80f60,
         "hotplug_deregister_callback":0x858f0, "hotplug_register_callback":0x856b0,
         "handle_events":0x84c40, "error_name":0x81a00}
# No dynamic hotplug: reconnect by restarting program. Never detach CCID driver
# and never try raw USB. All unneeded native USB entry points fail or do nothing.
STUBS = {"has_capability":0, "hotplug_deregister_callback":0,
         "hotplug_register_callback":-12, "handle_events":-12,
         "kernel_driver_active":0, "detach_kernel_driver":-12}
CALLBACKS = [name for name in ENTRY if name not in STUBS]
assert len(CALLBACKS)*8 <= 0xab308-TABLE

def make_patch(raw):
    if hashlib.sha256(raw).hexdigest() != EXPECTED_SHA:
        raise ValueError("Wrong original library; expected exact CryptoIDA 2020 ZIP binary")
    out=bytearray(raw)
    for name,addr in ENTRY.items():
        if name in STUBS:
            # mov eax, immediate; ret
            code=b"\xb8"+struct.pack("<i",STUBS[name])+b"\xc3"
        else:
            target=TABLE+8*CALLBACKS.index(name)
            code=b"\xff\x25"+struct.pack("<i",target-(addr+6))
        out[addr:addr+len(code)]=code
    return out

def create_local_copy(original, destination):
    data=make_patch(pathlib.Path(original).read_bytes())
    p=pathlib.Path(destination)
    p.write_bytes(data)
    p.chmod(0o600)
    subprocess.run(["/usr/bin/codesign","--force","--sign","-",str(p)],check=True,
                   stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    return p

I=C.c_int32; U=C.c_uint32; P=C.c_void_p; P32=C.POINTER(I); PU=C.POINTER(U); PP=C.POINTER(P)

class PCI(C.Structure):
    _fields_=[("protocol",U),("length",U)]

class PCSC:
    def __init__(self):
        self.lib=C.CDLL("/System/Library/Frameworks/PCSC.framework/PCSC")
        def bind(name,args):
            f=getattr(self.lib,name); f.argtypes=args; f.restype=I; return f
        self.est=bind("SCardEstablishContext",[U,P,P,P32])
        self.rel=bind("SCardReleaseContext",[I])
        self.list=bind("SCardListReaders",[I,P,P,PU])
        self.connect=bind("SCardConnect",[I,C.c_char_p,U,U,P32,PU])
        self.status=bind("SCardStatus",[I,P,PU,PU,PU,P,PU])
        self.transmit=bind("SCardTransmit",[I,C.POINTER(PCI),P,U,P,P,PU])
        self.disconnect=bind("SCardDisconnect",[I,U])
        self.ctx=I()
        self.check(self.est(0,None,None,C.byref(self.ctx)),"SCardEstablishContext")
    @staticmethod
    def check(rv,where):
        if rv: raise RuntimeError(f"{where}: PC/SC 0x{rv & 0xffffffff:08x}")
    def readers(self):
        n=U()
        rv=self.list(self.ctx,None,None,C.byref(n))
        if rv & 0xffffffff == 0x8010002e: return []
        self.check(rv,"SCardListReaders")
        if not 0<n.value<=65536: return []
        b=C.create_string_buffer(n.value)
        self.check(self.list(self.ctx,None,b,C.byref(n)),"SCardListReaders")
        return [r for r in b.raw.split(b"\0") if r==READER or r.startswith(READER+b" ")]
    def open(self):
        readers=self.readers()
        if len(readers)!=1: raise RuntimeError("Connect exactly one CryptoIDA reader")
        card=I(); proto=U()
        self.check(self.connect(self.ctx,readers[0],2,3,C.byref(card),C.byref(proto)),"SCardConnect")
        try:
            name=C.create_string_buffer(1024); n=U(1024); state=U(); a=C.create_string_buffer(64); na=U(64)
            self.check(self.status(card,name,C.byref(n),C.byref(state),C.byref(proto),a,C.byref(na)),"SCardStatus")
            if a.raw[:na.value]!=ATR: raise RuntimeError("Unexpected ATR; refusing to communicate")
            if proto.value not in (1,2): raise RuntimeError("Unexpected PC/SC protocol")
            return card.value,proto.value,a.raw[:na.value]
        except Exception:
            self.disconnect(card,0); raise
    def exchange(self,card,proto,data):
        if not 4<=len(data)<=2038: raise ValueError("Invalid APDU length")
        send=C.create_string_buffer(data); recv=C.create_string_buffer(2038); n=U(len(recv))
        pci=PCI(proto,C.sizeof(PCI))
        self.check(self.transmit(card,C.byref(pci),send,len(data),None,recv,C.byref(n)),"SCardTransmit")
        if not 2<=n.value<=2038: raise RuntimeError("Invalid APDU response length")
        return recv.raw[:n.value]
    def close(self,card): self.disconnect(card,0) # leave card powered; no reset
    def dispose(self): self.rel(self.ctx)

def ccid_response(request, exchange, atr):
    """Convert only the two CCID messages observed in the exact vendor binary.
    The APDU payload is passed without alteration; no PIN/APDU logging."""
    if len(request)<10 or request[5]!=0:
        raise ValueError("Invalid CCID header")
    n=struct.unpack_from("<I",request,1)[0]
    if n!=len(request)-10: raise ValueError("Invalid CCID payload length")
    if request[0]==0x62 and not n:
        payload=atr
    elif request[0]==0x6f and n>=4:
        payload=exchange(request[10:])
    else:
        raise ValueError("Unsupported CCID command")
    return b"\x80"+struct.pack("<I",len(payload))+request[5:7]+b"\0\0\0"+payload

class Adapter:
    def __init__(self, lib, pcsc):
        self.lib=lib; self.pcsc=pcsc; self.keep=[]; self.lists={}; self.handles={}
        self.next_handle=0x1000; self.lock=threading.RLock(); self.errors=[]; self.exchanges=0
        # Synthetic descriptor data only for PC/SC reader classification.
        self.desc=bytes.fromhex("12011001000000405c052302000101020001")
        self.alt=C.create_string_buffer(40); self.alt[0:9]=bytes([9,4,0,0,2,11,0,0,0])
        self.interface=C.create_string_buffer(16)
        struct.pack_into("<Qi",self.interface,0,C.addressof(self.alt),1)
        self.config=C.create_string_buffer(40)
        self.config[0:9]=bytes([9,2,9,0,1,1,0,128,50])
        struct.pack_into("<Q",self.config,16,C.addressof(self.interface))
        self.error_text=C.create_string_buffer(b"PC/SC transport error")
        def callback(name, result, args, f, fallback=-1):
            def safe(*a):
                try:
                    with self.lock: return f(*a)
                except Exception as e:
                    self.errors.append(str(e)[:200])
                    return fallback
            cb=C.CFUNCTYPE(result,*args)(safe)
            self.keep.append(cb)
            # __TEXT is loaded at image base, C_Initialize offset verified 0x40c0.
            base=C.cast(lib.C_Initialize,P).value-0x40c0
            where=base+TABLE+8*CALLBACKS.index(name)
            P.from_address(where).value=C.cast(cb,P).value
        cb=callback
        cb("init",I,[PP],lambda p: self.init(p))
        cb("exit",None,[P],lambda p: None,None)
        cb("get_device_list",C.c_ssize_t,[P,PP],self.get_list)
        cb("free_device_list",None,[P,I],lambda a,b:self.lists.pop(a,None) and None,None)
        cb("get_device_descriptor",I,[P,P],self.get_desc)
        cb("get_device_address",C.c_uint8,[P],lambda p:1,0)
        cb("get_active_config_descriptor",I,[P,PP],self.get_config)
        cb("get_config_descriptor",I,[P,C.c_uint8,PP],lambda p,i,o:self.get_config(p,o) if i==0 else -1)
        cb("free_config_descriptor",None,[P],lambda p:None,None)
        cb("open",I,[P,PP],self.open)
        cb("close",None,[P],self.close,None)
        cb("claim_interface",I,[P,I],lambda h,i:0 if h in self.handles else -1)
        cb("release_interface",I,[P,I],lambda h,i:0)
        cb("bulk_transfer",I,[P,C.c_uint8,P,I,P32,U],self.bulk)
        # Never reset automatically or re-send a command.
        cb("reset_device",I,[P],lambda h:-12)
        cb("error_name",P,[I],lambda e:C.addressof(self.error_text),None)
    def init(self,p):
        if p: p[0]=1
        return 0
    def get_list(self,ctx,out):
        if not out: return -1
        r=self.pcsc.readers()
        if len(r)>1: raise RuntimeError("Multiple CryptoIDA readers; disconnect extras")
        a=(P*2)(0x100 if r else None,None)
        addr=C.addressof(a); self.lists[addr]=a; out[0]=addr
        return int(bool(r))
    def get_desc(self,dev,out):
        if dev!=0x100 or not out: return -1
        C.memmove(out,self.desc,len(self.desc)); return 0
    def get_config(self,dev,out):
        if dev!=0x100 or not out: return -1
        out[0]=C.addressof(self.config); return 0
    def open(self,dev,out):
        if dev!=0x100 or not out: return -1
        card,proto,atr=self.pcsc.open()
        h=self.next_handle; self.next_handle+=1
        self.handles[h]=[card,proto,atr,None]; out[0]=h; return 0
    def close(self,h):
        entry=self.handles.pop(h,None)
        if entry: self.pcsc.close(entry[0])
    def bulk(self,h,ep,data,length,transferred,timeout):
        if not transferred: return -1
        transferred[0]=0
        if h not in self.handles or not data or not 0<length<=2048: return -1
        entry=self.handles[h]
        if ep==2:
            if entry[3] is not None: return -1
            request=C.string_at(data,length)
            def exchange(apdu):
                self.exchanges+=1
                return self.pcsc.exchange(entry[0],entry[1],apdu)
            entry[3]=ccid_response(request,exchange,entry[2])
            transferred[0]=length
        elif ep==0x82:
            answer=entry[3]
            if answer is None or len(answer)>length: return -1
            C.memmove(data,answer,len(answer)); transferred[0]=len(answer); entry[3]=None
        else: return -1
        return 0
    def dispose(self):
        for h in list(self.handles): self.close(h)
        self.pcsc.dispose()
