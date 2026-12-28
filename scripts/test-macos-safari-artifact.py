"""Mutate a real unsigned Safari link inside the isolated cross-build sandbox."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import argparse,ctypes,hashlib,importlib.util,json,os,plistlib,struct,unittest
from pathlib import Path
HERE=Path(__file__).parent

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
b=module('safari_entry_resources',HERE/'assemble-safari-resources.py')
RESOURCES=1+len(b.ASSETS)  # and the manifest
PROVIDER=13+RESOURCES  # first provider file of the application payload
a=module('safari_entry_artifact',HERE/'macos-artifact.py')
e=module('safari_entry_trace',HERE/'macos-safari-artifact.py')
parser=argparse.ArgumentParser()
parser.add_argument('--target',choices=('aarch64-apple-darwin','x86_64-apple-darwin'),required=True)
parser.add_argument('--edition',choices=('community','commercial'),required=True)
parser.add_argument('--prepare-info',action='store_true')
parser.add_argument('--native-reader',action='store_true')
args=parser.parse_args()
info={'CFBundleIdentifier':'ai.milvago.'+args.edition+'.safari-extension','CFBundleName':'Milvago Browser','CFBundleDisplayName':'Milvago Browser',
    'CFBundleExecutable':'milvago-safari-extension','CFBundlePackageType':'XPC!','CFBundleShortVersionString':'9.99.1','CFBundleVersion':'9.99.1',
    'CFBundleDevelopmentRegion':'en','LSMinimumSystemVersion':'15.0','NSExtension':{'NSExtensionPointIdentifier':'com.apple.Safari.web-extension','NSExtensionPrincipalClass':'MLVSafariRequestHandler'}}
pin_input=b.canonical({'schema':1,'edition':args.edition,'release':'9.99.1','team_id':'AAAAAAAAAA','agent_cdhashes':['07'*20]})
if args.prepare_info:
    raw=b.plist_data((HERE.parent/'packaging/macos/safari-extension-Info.plist.in').read_bytes(),{'EDITION':args.edition,'AGENT_VERSION':'9.99.1'},info)
    fd=os.open('/scratch/safari-entry-info.plist',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False)as out:out.write(raw);out.flush();os.fsync(fd)
    finally:os.close(fd)
    raise SystemExit(0)

if not args.native_reader:raise SystemExit('Explicit native-reader sandbox profile required')


class NativeExpected(ctypes.Structure):
    _fields_=[('team',ctypes.c_char*11),('release',ctypes.c_char*24),('source',ctypes.c_char*65),('binary',ctypes.c_char*65),
              ('edition',ctypes.c_uint32),('profile',ctypes.c_uint32),('count',ctypes.c_uint32),('cpus',ctypes.c_uint32*2),('bytes',ctypes.c_uint64),('sha256',ctypes.c_uint8*32)]


class CapturePart(ctypes.Structure):
    _fields_=[('bytes',ctypes.c_uint64),('sha256',ctypes.c_uint8*32)]


class NativeUnsignedSafari(ctypes.Structure):
    _fields_=[('info',CapturePart),('executable',CapturePart),('resources',CapturePart*RESOURCES)]


class NativeSignedSafari(ctypes.Structure):
    _fields_=[('safari',NativeExpected),('info',CapturePart),('seal',CapturePart),('resources',CapturePart*RESOURCES),('pins_size',ctypes.c_uint32),('pins_bytes',ctypes.c_uint8*16384)]


class NativeUnsignedProvider(ctypes.Structure):
    _fields_=[('info',CapturePart),('executable',CapturePart),('pins',CapturePart),('locales',CapturePart*4),('profile',CapturePart)]


class NativeSignedProvider(ctypes.Structure):
    _fields_=[('provider',NativeExpected),('info',CapturePart),('pins',CapturePart),('profile',CapturePart),('seal',CapturePart),('locales',CapturePart*4),('pins_size',ctypes.c_uint32),('pins_bytes',ctypes.c_uint8*8192)]


class NativeUnsignedApplication(ctypes.Structure):
    _fields_=[('info',CapturePart),('executable',CapturePart),('profile',CapturePart),('locales',CapturePart*8),('safari',NativeUnsignedSafari),('provider',NativeUnsignedProvider)]


class NativeSignedApplication(ctypes.Structure):
    _fields_=[('application',NativeExpected),('info',CapturePart),('profile',CapturePart),('seal',CapturePart),('locales',CapturePart*8),('safari',NativeSignedSafari),('provider',NativeSignedProvider),('root_agent_pins',ctypes.c_uint8*128)]


def signing_allocation(raw):
    count,size=struct.unpack_from('<2I',raw,16);end=32+size;assert raw[end:end+16]==bytes(16)
    offset=(len(raw)+15)&~15;after=bytearray(raw);after.extend(bytes(offset+256-len(raw)));after[offset:]=b'x'*256
    struct.pack_into('<2I',after,16,count+1,size+16);struct.pack_into('<4I',after,end,0x1d,16,offset,256)
    position=32;link=None
    for _ in range(count):
        cmd,amount=struct.unpack_from('<2I',raw,position)
        if cmd==0x19 and raw[position+8:position+24].rstrip(b'\0')==b'__LINKEDIT':link=position
        position+=amount
    assert link is not None
    oldvm=struct.unpack_from('<Q',raw,link+32)[0];amount=len(after)-struct.unpack_from('<Q',raw,link+40)[0];page=16384 if args.target.startswith('aarch64')else 4096
    struct.pack_into('<Q',after,link+32,oldvm if oldvm>=amount else(amount+page-1)&~(page-1));struct.pack_into('<Q',after,link+48,amount)
    return bytes(after)


class NativeReader:
    def __init__(self):
        self.library=ctypes.CDLL('/scratch/safari-native-reader.so');self.call=self.library.mlv_safari_entry_matches
        self.call.argtypes=[ctypes.c_int,ctypes.POINTER(NativeExpected),ctypes.POINTER(ctypes.c_uint8),ctypes.c_size_t];self.call.restype=ctypes.c_int
        self.ordinal=self.library.mlv_safari_test_library_ordinal;self.ordinal.argtypes=[ctypes.c_uint32,ctypes.c_uint,ctypes.c_uint32];self.ordinal.restype=ctypes.c_int
        self.delta=self.library.mlv_safari_bundle_delta;self.delta.argtypes=[ctypes.POINTER(ctypes.c_int),ctypes.POINTER(ctypes.c_int),ctypes.POINTER(NativeUnsignedSafari),ctypes.POINTER(NativeSignedSafari)];self.delta.restype=ctypes.c_int
        self.application_delta=self.library.mlv_application_bundle_delta;self.application_delta.argtypes=[ctypes.POINTER(ctypes.c_int),ctypes.POINTER(ctypes.c_int),ctypes.POINTER(NativeUnsignedApplication),ctypes.POINTER(NativeSignedApplication)];self.application_delta.restype=ctypes.c_int
        assert ctypes.sizeof(NativeExpected)==232 and NativeExpected.bytes.offset==192
        assert ctypes.sizeof(NativeUnsignedSafari)==1200 and NativeUnsignedSafari.resources.offset==80 and ctypes.sizeof(NativeSignedSafari)==17824
        assert ctypes.sizeof(NativeUnsignedApplication)==1960 and NativeUnsignedApplication.safari.offset==440 and NativeUnsignedApplication.provider.offset==1640
        assert ctypes.sizeof(NativeSignedApplication)==27376 and NativeSignedApplication.safari.offset==672 and NativeSignedApplication.provider.offset==18496
        self.calls=0;self.bundle_calls=0;self.application_calls=0
    def accepts(self,raw,cpus=None,pins=pin_input):
        assert type(raw)is bytes and len(raw)<=128*1024*1024 and 0<len(pins)<=16384
        cpus=cpus or [0x100000c if args.target.startswith('aarch64')else 0x1000007]
        expected=NativeExpected();expected.profile=5;expected.count=len(cpus);expected.bytes=len(raw)
        for index,cpu in enumerate(cpus):expected.cpus[index]=cpu
        pin_bytes=(ctypes.c_uint8*len(pins)).from_buffer_copy(pins);path='/scratch/safari-native-input-'+str(self.calls)+'.bin';self.calls+=1
        fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            view=memoryview(raw)
            while view:
                count=os.write(fd,view);assert count>0;view=view[count:]
            return self.call(fd,ctypes.byref(expected),pin_bytes,len(pins))==1
        finally:os.close(fd);os.unlink(path)
    def bundle_accepts(self,before,after,cpu):
        assert 64<=len(before)<len(after)<=128*1024*1024
        # Resource bytes and signature allocation below are synthetic. Only
        # the unsigned executable comes from the real Safari cross-link.
        resources=[b'resource-'+str(i).encode()for i in range(RESOURCES)];info=b'captured-info';descriptors=[[],[]];paths=[]
        part=lambda raw:CapturePart(len(raw),(ctypes.c_uint8*32).from_buffer_copy(hashlib.sha256(raw).digest()))
        unsigned=NativeUnsignedSafari();signed=NativeSignedSafari();unsigned.info=signed.info=part(info);unsigned.executable=part(before)
        signed.safari.profile=5;signed.safari.count=1;signed.safari.cpus[0]=cpu;signed.safari.bytes=len(after)
        for i,raw in enumerate(resources):unsigned.resources[i]=signed.resources[i]=part(raw)
        sequence=self.bundle_calls;self.bundle_calls+=1
        try:
            for side,binary in enumerate((before,after)):
                for i,raw in enumerate([info,binary,*resources]):
                    path='/scratch/safari-delta-'+str(sequence)+'-'+str(side)+'-'+str(i);fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600);paths.append(path);descriptors[side].append(fd)
                    view=memoryview(raw)
                    while view:
                        count=os.write(fd,view);assert count>0;view=view[count:]
            left=(ctypes.c_int*(2+RESOURCES))(*descriptors[0]);right=(ctypes.c_int*(2+RESOURCES))(*descriptors[1]);return self.delta(left,right,ctypes.byref(unsigned),ctypes.byref(signed))==1
        finally:
            for row in descriptors:
                for fd in row:os.close(fd)
            for path in paths:os.unlink(path)

    def check_application_delta(self,app,safari):
        # Real App and Safari unsigned links are byte carriers. The Provider
        # carrier deliberately repeats App bytes in a distinct file; this is
        # neither a real Provider link nor a signature or whole-bundle fixture.
        cpu=0x100000c if args.target.startswith('aarch64')else 0x1000007
        binaries=[app,safari,app];outputs=[signing_allocation(raw)for raw in binaries]
        rows=[b'outer-info',app,b'opaque-profile',*[b'locale-'+str(i).encode()for i in range(8)],b'safari-info',safari,*[b'resource-'+str(i).encode()for i in range(RESOURCES)],b'provider-info',app,b'pins',*[b'provider-locale-'+str(i).encode()for i in range(4)],b'opaque-profile']
        assert len(rows)==21+RESOURCES;other=list(rows)
        for i,raw in zip((1,12,PROVIDER+1),outputs):other[i]=raw
        part=lambda raw:CapturePart(len(raw),(ctypes.c_uint8*32).from_buffer_copy(hashlib.sha256(raw).digest()))
        unsigned=NativeUnsignedApplication();signed=NativeSignedApplication()
        unsigned.info=signed.info=part(rows[0]);unsigned.executable=part(app);unsigned.profile=signed.profile=part(rows[2]);signed.seal=part(b'outer-seal')
        for i in range(8):unsigned.locales[i]=signed.locales[i]=part(rows[3+i])
        unsigned.safari.info=signed.safari.info=part(rows[11]);unsigned.safari.executable=part(safari);signed.safari.seal=part(b'safari-seal')
        for i in range(RESOURCES):unsigned.safari.resources[i]=signed.safari.resources[i]=part(rows[13+i])
        unsigned.provider.info=signed.provider.info=part(rows[PROVIDER]);unsigned.provider.executable=part(app);unsigned.provider.pins=signed.provider.pins=part(rows[PROVIDER+2]);unsigned.provider.profile=signed.provider.profile=part(rows[PROVIDER+7]);signed.provider.seal=part(b'provider-seal')
        for i in range(4):unsigned.provider.locales[i]=signed.provider.locales[i]=part(rows[PROVIDER+3+i])
        for identity,role,raw in zip((signed.application,signed.safari.safari,signed.provider.provider),(6,5,4),outputs):
            identity.profile=role;identity.edition=int(args.edition=='commercial');identity.count=1;identity.cpus[0]=cpu;identity.bytes=len(raw);identity.sha256=(ctypes.c_uint8*32).from_buffer_copy(hashlib.sha256(raw).digest())
        descriptors=[[],[]];paths=[]
        try:
            for side,contents in enumerate((rows,other)):
                for i,raw in enumerate(contents):
                    path='/scratch/application-delta-'+str(side)+'-'+str(i);fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600);paths.append(path);descriptors[side].append(fd);view=memoryview(raw)
                    while view:
                        count=os.write(fd,view);assert count>0;view=view[count:]
            left=(ctypes.c_int*(21+RESOURCES))(*descriptors[0]);right=(ctypes.c_int*(21+RESOURCES))(*descriptors[1])
            def accepted():
                self.application_calls+=1;return self.application_delta(left,right,ctypes.byref(unsigned),ctypes.byref(signed))==1
            assert accepted()
            for side,contents in enumerate((rows,other)):
                for i,raw in enumerate(contents):
                    if i in (1,12,PROVIDER+1):continue
                    assert os.pwrite(descriptors[side][i],bytes([raw[0]^1]),0)==1
                    assert not accepted(),(side,i)
                    assert os.pwrite(descriptors[side][i],raw[:1],0)==1
                    assert accepted(),('restored',side,i)
            for i in (1,12,PROVIDER+1):
                raw=other[i];position=32;entry=None
                for _ in range(struct.unpack_from('<I',raw,16)[0]):
                    cmd,size=struct.unpack_from('<2I',raw,position)
                    if cmd==0x80000028:entry=struct.unpack_from('<Q',raw,position+8)[0]
                    position+=size
                assert entry is not None;assert os.pwrite(descriptors[1][i],bytes([raw[entry]^1]),entry)==1;assert not accepted();assert os.pwrite(descriptors[1][i],raw[entry:entry+1],entry)==1;assert accepted()
            original=right[PROVIDER+7]
            for alias in (left[2],right[2]):right[PROVIDER+7]=alias;assert not accepted()
            right[PROVIDER+7]=original;assert accepted()
            unsigned.info.sha256[0]^=1;assert not accepted();unsigned.info.sha256[0]^=1;assert accepted()
        finally:
            for row in descriptors:
                for fd in row:os.close(fd)
            for path in paths:os.unlink(path)


native=NativeReader()


def toy_entry(cpu):
    # This deliberately contains no code signature or functional Safari app.
    # It is a two-architecture structural oracle for the bounded byte reader.
    arm=cpu==0x100000c;page=16384 if arm else 4096;base=0x100000000;entry=2048;pin_offset=1280
    def fixed(name):return name.ljust(16,b'\0')
    def section(name,segment,address,size,offset,flags=0,r1=0,r2=0):
        return struct.pack('<16s16sQQIIIIIIII',fixed(name),fixed(segment),address,size,offset,0,0,0,flags,r1,r2,0)
    def segment(name,va,vs,off,size,mode,sections=(),flags=0):
        return struct.pack('<II16sQQQQIIII',0x19,72+80*len(sections),fixed(name),va,vs,off,size,mode,mode,len(sections),flags)+b''.join(sections)
    text=segment(b'__TEXT',base,page,0,page,5,[section(b'__info_plist',b'__TEXT',base+1024,8,1024),
        section(b'__mlv_spins',b'__TEXT',base+pin_offset,len(pin_input),pin_offset),section(b'__stubs',b'__TEXT',base+entry,12 if arm else 6,entry,0x80000408,0,12 if arm else 6)])
    data=segment(b'__DATA_CONST',base+page,page,page,8,3,[section(b'__got',b'__DATA_CONST',base+page,8,page,6,1)],0x10)
    link=page*2;symoff=link;stroff=link+16;strings=b'\0_NSExtensionMain\0';indirect=link+80;fixoff=link+88
    starts=struct.pack('<4I',3,0,16,0)+struct.pack('<IHHQIHH',24,page,2,page,0,1,0)
    fix=struct.pack('<7I',0,28,68,72,1,1,0)+starts+struct.pack('<I',1)+b'_NSExtensionMain\0'
    foundation=e.FOUNDATION+b'\0';length=(24+len(foundation)+7)&~7
    dylib=struct.pack('<6I',0xc,length,24,0,0,0)+foundation+b'\0'*(length-24-len(foundation))
    commands=[text,data,segment(b'__LINKEDIT',base+page*2,1024,link,1024,1),struct.pack('<6I',2,24,symoff,1,stroff,len(strings)),
              struct.pack('<20I',0xb,80,0,0,0,0,0,1,0,0,0,0,0,0,indirect,2,0,0,0,0),dylib,
              struct.pack('<3I',0xe,32,12)+b'/usr/lib/dyld\0'+b'\0'*6,struct.pack('<IIQQ',0x80000028,24,entry,0),
              struct.pack('<6I',0x32,24,1,0xf0000,0x1a0500,0),struct.pack('<4I',0x80000034,16,fixoff,len(fix))]
    table=b''.join(commands);raw=bytearray(link+1024);raw[:32]=struct.pack('<8I',0xfeedfacf,cpu,0 if arm else 0x80000003,2,len(commands),len(table),0x200085,0);raw[32:32+len(table)]=table
    raw[1024:1032]=b'<info/>\0';raw[pin_offset:pin_offset+len(pin_input)]=pin_input
    if arm:
        immediate=page//4096;adrp=0x90000010|((immediate&3)<<29)|(((immediate>>2)&0x7ffff)<<5);raw[entry:entry+12]=struct.pack('<3I',adrp,0xf9400210,0xd61f0200)
    else:raw[entry:entry+6]=b'\xff\x25'+struct.pack('<i',page-entry-6)
    struct.pack_into('<Q',raw,page,1<<63);struct.pack_into('<IBBHQ',raw,symoff,1,1,0,0x100,0);raw[stroff:stroff+len(strings)]=strings
    struct.pack_into('<2I',raw,indirect,0,0);raw[fixoff:fixoff+len(fix)]=fix
    return bytes(raw),pin_offset,entry


class SafariEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=Path('/scratch/safari-extension-link-fixture').read_bytes();cls.commands={};cls.segments=[];cls.sections=[];pos=32
        assert native.accepts(cls.raw),'native reader must accept the actual linked Safari recipe'
        cls.entry=None
        for _ in range(struct.unpack_from('<I',cls.raw,16)[0]):
            cmd,size=struct.unpack_from('<II',cls.raw,pos);cls.commands[cmd]=pos
            if cmd==0x80000028:cls.entry=struct.unpack_from('<Q',cls.raw,pos+8)[0]
            if cmd==0xc:
                off=struct.unpack_from('<I',cls.raw,pos+8)[0]
                if cls.raw[pos+off:pos+size].split(b'\0')[0]==e.FOUNDATION:cls.foundation_command=pos
            if cmd==0x19:
                name=cls.raw[pos+8:pos+24].rstrip(b'\0');va,vs,off,amount=struct.unpack_from('<QQQQ',cls.raw,pos+24)
                cls.segments.append((name,pos,va,off,amount))
                for i in range(struct.unpack_from('<I',cls.raw,pos+64)[0]):
                    q=pos+72+i*80;cls.sections.append((cls.raw[q:q+16].rstrip(b'\0'),q))
            pos+=size
        cls.trace=e.inspect_entry(cls.raw,args.target,cls.entry,b.require);cls.slot=cls.trace['got_offset']
        cls.fixcmd=cls.commands[0x80000034];cls.fix,cls.fixsize=struct.unpack_from('<II',cls.raw,cls.fixcmd+8)
        cls.header=struct.unpack_from('<7I',cls.raw,cls.fix);cls.import_index=struct.unpack_from('<Q',cls.raw,cls.slot)[0]&0xffffff
        cls.import_at=cls.fix+cls.header[2]+cls.import_index*4
        dy=struct.unpack_from('<18I',cls.raw,cls.commands[0xb]+8);symoff,_,stroff,_=struct.unpack_from('<4I',cls.raw,cls.commands[2]+8)
        stub=next(p for name,p in cls.sections if name==b'__stubs');r1=struct.unpack_from('<I',cls.raw,stub+68)[0]
        stubindex=(cls.entry-struct.unpack_from('<I',cls.raw,stub+48)[0])//struct.unpack_from('<I',cls.raw,stub+72)[0]
        cls.indirect=dy[12]+(r1+stubindex)*4;symbol=struct.unpack_from('<I',cls.raw,cls.indirect)[0];cls.nlist=symoff+symbol*16
        cls.symbol_name=stroff+struct.unpack_from('<I',cls.raw,cls.nlist)[0]
        start=cls.fix+cls.header[1]
        for index,(name,_,_,off,amount)in enumerate(cls.segments):
            if off<=cls.slot<off+amount:
                rel=struct.unpack_from('<I',cls.raw,start+4+index*4)[0];block=start+rel;page=struct.unpack_from('<H',cls.raw,block+4)[0]
                cls.page_start=block+22+((cls.slot-off)//page)*2;cls.start_block=block;break
    def rejected(self,raw):
        self.assertFalse(native.accepts(bytes(raw)),'native C reader accepted a rejected byte mutation')
        with self.assertRaises((ValueError,UnicodeError,struct.error)):a.inspect_safari(bytes(raw),args.target,info,b)
    def patch(self,offset,fmt,value):
        raw=bytearray(self.raw);struct.pack_into(fmt,raw,offset,value);return raw
    def convert_imports(self,fmt,addend=0):
        old=self.raw[self.fix:self.fix+self.fixsize];header=list(self.header);body=bytearray(old[:header[2]])
        for index in range(header[4]):
            value=struct.unpack_from('<I',old,header[2]+index*4)[0]
            if fmt==2:body+=struct.pack('<Ii',value,addend if index==self.import_index else 0)
            else:
                lib=value&255;lib=(lib-256)&65535 if lib>0xf0 else lib
                body+=struct.pack('<Qq',lib|((value>>8)&1)<<16|(value>>9)<<32,addend if index==self.import_index else 0)
        header[3]=len(body);header[5]=fmt;body+=old[self.header[3]:];struct.pack_into('<7I',body,0,*header)
        raw=bytearray(self.raw);padding=(-len(raw))%8;raw+=b'\0'*padding;offset=len(raw);raw+=body
        struct.pack_into('<II',raw,self.fixcmd+8,offset,len(body))
        link=next(s for s in self.segments if s[0]==b'__LINKEDIT');newsize=len(raw)-link[3]
        struct.pack_into('<Q',raw,link[1]+32,newsize);struct.pack_into('<Q',raw,link[1]+48,newsize)
        return raw
    def test_real_safari_entry_has_exact_metadata_and_foundation_binding(self):
        facts=a.inspect_safari(self.raw,args.target,info,b);self.assertEqual(facts['kind'],'unsigned-safari-appex-macho');self.assertFalse(facts['signed'])
        self.assertEqual(plistlib.loads(a.safari_bundle_info(self.raw,args.target,info,b)),info)
        self.assertEqual(self.trace['profile'],'foundation-nsextension-main-chained-v1');self.assertGreater(self.trace['binding_ordinal'],0)
    def test_runtime_pins_are_the_exact_independent_compiler_input(self):
        facts=a.inspect_safari_pins(self.raw,args.target,info,'AAAAAAAAAA',pin_input,b)
        self.assertEqual(facts['compiled_agent_pins_sha256'],b.sha(pin_input))
        self.assertFalse(facts['agent_pins_authenticated']);self.assertTrue(facts['needs_authenticated_agent_pins']);self.assertFalse(facts['installable'])
    def test_expected_pin_schema_edition_team_release_and_hashes_are_checked(self):
        profile=json.loads(pin_input)
        for field,value in [('schema',True),('edition','other'),('team_id','BBBBBBBBBB'),('release','9.99.2'),('agent_cdhashes',[]),('agent_cdhashes',['0'*40]),('agent_cdhashes',['07'*20,'07'*20]),('agent_cdhashes',['AB'*20])]:
            changed=dict(profile);changed[field]=value
            with self.assertRaises(ValueError):a.inspect_safari_pins(self.raw,args.target,info,'AAAAAAAAAA',b.canonical(changed),b)
        for release in (False,1,'bad','01.2.3',['image']):
            wrong=dict(info);wrong['CFBundleVersion']=wrong['CFBundleShortVersionString']=release
            changed=dict(profile);changed['release']=release
            with self.assertRaises(ValueError):a.safari_expected_pins(wrong,'AAAAAAAAAA',b.canonical(changed),b)
        for raw in [pin_input+b' ',b'{"schema":1,"schema":1}',b'x'*16385]:
            with self.assertRaises(ValueError):a.inspect_safari_pins(self.raw,args.target,info,'AAAAAAAAAA',raw,b)
    def test_pin_section_changes_or_absence_are_refused(self):
        section=next(pos for name,pos in self.sections if name==b'__mlv_spins')
        offset=struct.unpack_from('<I',self.raw,section+48)[0]
        self.assertEqual(self.raw[offset:offset+len(pin_input)],pin_input)
        raw=bytearray(self.raw);raw[offset+len(pin_input)-3]^=1
        self.assertFalse(native.accepts(bytes(raw)))
        with self.assertRaises(ValueError):a.inspect_safari_pins(bytes(raw),args.target,info,'AAAAAAAAAA',pin_input,b)
        address=struct.unpack_from('<Q',self.raw,section+32)[0]
        raw=self.patch(section+32,'<Q',address+8)
        self.assertFalse(native.accepts(bytes(raw)))
        with self.assertRaises(ValueError):a.inspect_safari_pins(bytes(raw),args.target,info,'AAAAAAAAAA',pin_input,b)
        header_end=32+struct.unpack_from('<I',self.raw,20)[0]
        text=next(row for row in self.segments if row[0]==b'__TEXT')
        occupied=[(0,header_end)]
        for _,position in self.sections:
            address,size,off=struct.unpack_from('<QQI',self.raw,position+32)
            if size and text[2]<=address<text[2]+text[4]:occupied.append((off,off+size))
        occupied.sort();cursor=text[3];gap=None
        for begin,end in occupied+[(text[3]+text[4],text[3]+text[4])]:
            candidate=(cursor+7)&~7
            if begin-candidate>=len(pin_input):gap=candidate;break
            cursor=max(cursor,end)
        self.assertIsNotNone(gap,'fixture requires unused TEXT padding')
        raw=bytearray(self.raw);raw[gap:gap+len(pin_input)]=pin_input
        raw[offset]^=1;struct.pack_into('<I',raw,section+48,gap)
        self.assertFalse(native.accepts(bytes(raw)))
        with self.assertRaises(ValueError):a.inspect_safari_pins(bytes(raw),args.target,info,'AAAAAAAAAA',pin_input,b)
        raw=bytearray(self.raw);raw[section+2]^=1
        self.assertFalse(native.accepts(bytes(raw)))
        with self.assertRaises(ValueError):a.inspect_safari_pins(bytes(raw),args.target,info,'AAAAAAAAAA',pin_input,b)
    def test_duplicate_pin_sections_are_never_selected_arbitrarily(self):
        section=next(pos for name,pos in self.sections if name==b'__const')
        raw=bytearray(self.raw);raw[section:section+16]=b'__mlv_spins'+b'\0'*5
        self.assertFalse(native.accepts(bytes(raw)))
        with self.assertRaises(ValueError):a.inspect_safari_pins(bytes(raw),args.target,info,'AAAAAAAAAA',pin_input,b)
    def test_existing_executable_profile_does_not_accept_the_stub_entry(self):
        with self.assertRaises(ValueError):a._inspect_executable(self.raw,args.target,info,b,'unchanged-executable')
    def test_entry_alignment_and_stub_instructions_are_checked(self):
        for delta in (1,2,4):self.rejected(self.patch(self.commands[0x80000028]+8,'<Q',self.entry+delta))
        for offset in range(12 if args.target.startswith('aarch64')else 6):
            raw=bytearray(self.raw);raw[self.entry+offset]^=1;self.rejected(raw)
    def test_stub_cannot_target_a_different_got_slot(self):
        if args.target.startswith('aarch64'):
            pos=self.entry+4;value=struct.unpack_from('<I',self.raw,pos)[0]+(1<<10);self.rejected(self.patch(pos,'<I',value))
        else:
            pos=self.entry+2;value=struct.unpack_from('<i',self.raw,pos)[0]+8;self.rejected(self.patch(pos,'<i',value))
    def test_indirect_symbols_and_nlist_must_agree(self):
        self.rejected(self.patch(self.indirect,'<I',0x80000000))
        self.rejected(self.patch(self.nlist+4,'<B',0x0f));self.rejected(self.patch(self.nlist+5,'<B',1))
        raw=bytearray(self.raw);raw[self.symbol_name+1]^=1;self.rejected(raw)
    def test_dyld_special_ordinals_are_not_positive_library_numbers(self):
        self.assertEqual(e.positive_library_ordinal(0xf0,8,253,b.require),240)
        self.assertEqual(native.ordinal(0xf0,8,253),1);self.assertEqual(native.ordinal(0xf0,16,65535),1)
        for bits,values in [(8,(0,*range(0xf1,0x100))),(16,(0,0xf1,0x100,*range(0xfff1,0x10000)))]:
            for value in values:
                self.assertEqual(native.ordinal(value,bits,65535),0)
                with self.assertRaises(ValueError):e.positive_library_ordinal(value,bits,65535,b.require)

    def test_nlist_ordinal_and_weak_or_flat_bindings_are_refused(self):
        for desc in (0,0xf100,0xff00,0xfe00,0x140,0x200):self.rejected(self.patch(self.nlist+6,'<H',desc))
    def test_foundation_must_be_a_strong_exact_framework_import(self):
        self.rejected(self.patch(self.foundation_command,'<I',0x80000018))
        pos=self.foundation_command;offset=struct.unpack_from('<I',self.raw,pos+8)[0];raw=bytearray(self.raw);raw[pos+offset+1]^=1;self.rejected(raw)
    def test_selected_pointer_must_be_a_zero_addend_reserved_free_bind(self):
        word=struct.unpack_from('<Q',self.raw,self.slot)[0]
        for changed in (word&~(1<<63),word|(1<<24),word|(1<<32),(word&~0xffffff)|0xffffff):self.rejected(self.patch(self.slot,'<Q',changed))
    def test_pointer_must_be_reached_by_its_real_chain(self):
        self.rejected(self.patch(self.page_start,'<H',0xffff))
        self.rejected(self.patch(self.page_start,'<H',0x8000))
        word=struct.unpack_from('<Q',self.raw,self.slot)[0]
        for step in (1,0xfff):self.rejected(self.patch(self.slot,'<Q',(word&~(0xfff<<51))|(step<<51)))
    def test_chain_format_page_geometry_and_segment_origin_are_fixed(self):
        for offset,fmt,value in [(6,'<H',6),(4,'<H',8192),(8,'<Q',0),(16,'<I',1)]:self.rejected(self.patch(self.start_block+offset,fmt,value))
    def test_import_names_ordinals_and_weak_flags_are_checked(self):
        item=struct.unpack_from('<I',self.raw,self.import_at)[0]
        for value in (item|256,item&~255,(item&~255)|255,(item&~255)|2):self.rejected(self.patch(self.import_at,'<I',value))
        name=self.fix+self.header[3]+(item>>9);raw=bytearray(self.raw);raw[name+1]^=1;self.rejected(raw)
    def test_import_formats_two_and_three_preserve_valid_zero_addends(self):
        for fmt in (2,3):
            raw=bytes(self.convert_imports(fmt));self.assertEqual(a.inspect_safari(raw,args.target,info,b)['kind'],'unsigned-safari-appex-macho');self.assertTrue(native.accepts(raw))
    def test_import_formats_two_and_three_reject_nonzero_addends(self):
        for fmt in (2,3):self.rejected(self.convert_imports(fmt,1));self.rejected(self.convert_imports(fmt,-1))
    def test_alternate_binder_dynamic_relocation_and_duplicate_fixups_are_refused(self):
        self.rejected(self.patch(self.commands[0x26],'<I',0x80000022))
        self.rejected(self.patch(self.commands[0x26],'<I',0x80000034))
        self.rejected(self.patch(self.commands[0xb]+8+15*4,'<I',1))
    def test_segment_mapping_flags_and_protections_cannot_change(self):
        for name,pos,_,_,_ in self.segments:
            if name==b'__PAGEZERO':continue
            flags=struct.unpack_from('<I',self.raw,pos+68)[0]
            self.rejected(self.patch(pos+68,'<I',flags|1))
            protection=struct.unpack_from('<I',self.raw,pos+56)[0]
            self.rejected(self.patch(pos+56,'<I',protection^4))
    def test_fixup_metadata_boundaries_and_formats_cannot_escape(self):
        for offset,value in [(0,1),(4,0),(8,0),(12,self.fixsize+1),(16,65537),(20,4),(24,1)]:self.rejected(self.patch(self.fix+offset,'<I',value))
        self.rejected(self.patch(self.fixcmd+8,'<I',len(self.raw)-8))
    def test_architecture_header_flags_and_role_metadata_are_checked(self):
        for offset,value in [(4,0),(8,1),(12,6),(28,1)]:self.rejected(self.patch(offset,'<I',value))
        flags=struct.unpack_from('<I',self.raw,24)[0]
        for value in (flags&~0x200000,flags|0x100,flags|0x20000):self.rejected(self.patch(24,'<I',value))
        wrong=dict(info);wrong['CFBundleIdentifier']='ai.milvago.foreign.safari-extension'
        with self.assertRaises(ValueError):a.inspect_safari(self.raw,args.target,wrong,b)

    def test_native_reader_checks_both_independent_synthetic_fat_slices(self):
        arm,pin_a,entry_a=toy_entry(0x100000c);intel,pin_i,entry_i=toy_entry(0x1000007)
        self.assertTrue(native.accepts(arm,[0x100000c]));self.assertTrue(native.accepts(intel,[0x1000007]))
        first=16384;second=(first+len(arm)+4095)&~4095;fat=bytearray(second+len(intel));struct.pack_into('>2I',fat,0,0xcafebabe,2)
        struct.pack_into('>5I',fat,8,0x100000c,0,first,len(arm),14);struct.pack_into('>5I',fat,28,0x1000007,0x80000003,second,len(intel),12)
        fat[first:first+len(arm)]=arm;fat[second:]=intel;self.assertTrue(native.accepts(bytes(fat),[0x100000c,0x1000007]))
        for offset in [first+pin_a,second+pin_i,first+entry_a,second+entry_i]:
            changed=bytearray(fat);changed[offset]^=1;self.assertFalse(native.accepts(bytes(changed),[0x100000c,0x1000007]))
        changed=bytearray(fat);struct.pack_into('>I',changed,32,3);self.assertFalse(native.accepts(bytes(changed),[0x100000c,0x1000007]))

    def test_native_reader_composes_closed_common_loader_guards(self):
        self.assertTrue(native.accepts(self.raw))
        for command in [0x8000001c,0x27,0x5,0x80000022]:
            changed=self.patch(self.commands[0x26],'<I',command);self.assertFalse(native.accepts(bytes(changed)))
        changed=self.patch(self.commands[0xe]+8,'<I',8);self.assertFalse(native.accepts(bytes(changed)))
        changed=self.patch(self.commands[0x32]+16,'<I',0);self.assertFalse(native.accepts(bytes(changed)))

    def test_native_reader_bounds_short_commands_and_truncated_files(self):
        for length in [0,1,31,32,64,len(self.raw)-1]:self.assertFalse(native.accepts(self.raw[:length]))
        changed=bytearray(self.raw);struct.pack_into('<2I',changed,16,1,8);struct.pack_into('<2I',changed,32,0xe,8)
        self.assertFalse(native.accepts(bytes(changed)))

    def test_native_bundle_delta_preserves_the_actual_linked_safari_executable(self):
        raw=self.raw;count,size=struct.unpack_from('<2I',raw,16);end=32+size;self.assertEqual(raw[end:end+16],bytes(16))
        offset=(len(raw)+15)&~15;after=bytearray(raw);after.extend(bytes(offset+256-len(raw)));after[offset:]=b'x'*256
        struct.pack_into('<2I',after,16,count+1,size+16);struct.pack_into('<4I',after,end,0x1d,16,offset,256)
        link=next(row for row in self.segments if row[0]==b'__LINKEDIT');position=link[1];oldvm=struct.unpack_from('<Q',raw,position+32)[0];amount=len(after)-link[3]
        page=16384 if args.target.startswith('aarch64')else 4096;vm=oldvm if oldvm>=amount else(amount+page-1)&~(page-1)
        struct.pack_into('<Q',after,position+32,vm);struct.pack_into('<Q',after,position+48,amount)
        cpu=0x100000c if args.target.startswith('aarch64')else 0x1000007
        self.assertTrue(native.bundle_accepts(raw,bytes(after),cpu));original=after[self.entry];after[self.entry]^=1
        self.assertFalse(native.bundle_accepts(raw,bytes(after),cpu));after[self.entry]=original;self.assertTrue(native.bundle_accepts(raw,bytes(after),cpu))

    def test_complete_application_delta_preserves_real_app_and_safari_byte_carriers(self):
        native.check_application_delta(Path('/scratch/safari-app-link-fixture').read_bytes(),self.raw)


suite=unittest.defaultTestLoader.loadTestsFromTestCase(SafariEntry);names=sorted(test.id().split('.')[-1]for test in suite)
result=unittest.TextTestRunner(verbosity=2).run(suite)
print('SAFARI_ENTRY_TEST_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'native_reader_compared':True,'native_checks':native.calls,'native_bundle_delta_checks':native.bundle_calls,'native_application_delta_checks':native.application_calls,'provider_byte_carrier_is_actual_provider':False,'fat_signature_qualified':False}))
raise SystemExit(0 if result.wasSuccessful()else 1)
