"""Closed Safari entry binding checks for the unsigned LLD chained-fixup recipe."""
import struct

FOUNDATION=b'/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation'
ENTRY=b'_NSExtensionMain'


def positive_library_ordinal(value,bits,available,require):
    require(type(value)is int and bits in (8,16)and 0<=value<(1<<bits))
    # dyld reserves the top fifteen encodings for special negative ordinals.
    if value>(1<<bits)-16:value-=1<<bits
    require(1<=value<=min(available,0xf0))
    return value


def inspect_entry(raw,target,entry,require):
    require(type(raw)is bytes and 32<len(raw)<=128*1024*1024 and type(entry)is int)
    require(target in ('aarch64-apple-darwin','x86_64-apple-darwin'))
    arm=target=='aarch64-apple-darwin';cpu=0x100000c if arm else 0x1000007
    magic,actual,subtype,kind,count,size,flags,reserved=struct.unpack_from('<8I',raw)
    require(magic==0xfeedfacf and actual==cpu and subtype==(0 if arm else 0x80000003)and kind==2 and reserved==0)
    require(1<=count<=256 and count*8<=size<=65536 and size+32<=len(raw)and size+32<=entry<len(raw))
    # LLD sets APP_EXTENSION_SAFE on dylibs only. An executable's header does
    # not attest -application_extension or the compiler's extension-safe APIs.
    require(flags&0x200085==0x200085 and not flags&(0x100|0x20000))
    def region(offset,length,low=0,high=None):
        high=len(raw)if high is None else high
        require(type(offset)is int and type(length)is int and low<=offset<=high and 0<=length<=high-offset)
        return raw[offset:offset+length]
    def cstring(offset,high,expected=None):
        region(offset,1,0,high);end=raw.find(b'\0',offset,min(high,offset+1025));require(end>=offset)
        value=raw[offset:end]
        if expected is not None:require(value==expected)
        return value
    segments=[];sections=[];imports=[];tables={};cursor=32
    for _ in range(count):
        cmd,length=struct.unpack_from('<II',raw,cursor);require(length>=8 and length%8==0 and cursor+length<=32+size)
        if cmd==0x19:
            require(length>=72 and len(segments)<32)
            name=raw[cursor+8:cursor+24].rstrip(b'\0');va,vs,fo,fs,maxprot,prot,nsects,sflags=struct.unpack_from('<QQQQIIII',raw,cursor+24)
            require(nsects<=128 and length==72+nsects*80 and fs<=vs and va+vs<1<<64)
            modes={b'__PAGEZERO':(0,0,0),b'__TEXT':(5,5,0),b'__DATA_CONST':(3,3,0x10),b'__DATA':(3,3,0),b'__LINKEDIT':(1,1,0)}
            require(name in modes and (maxprot,prot,sflags)==modes[name])
            region(fo,fs);segment={'name':name,'va':va,'vs':vs,'fo':fo,'fs':fs,'prot':prot,'index':len(segments)}
            for previous in segments:
                require(not vs or not previous['vs']or va+vs<=previous['va']or previous['va']+previous['vs']<=va)
                require(not fs or not previous['fs']or fo+fs<=previous['fo']or previous['fo']+previous['fs']<=fo)
            segments.append(segment)
            for n in range(nsects):
                at=cursor+72+n*80;sn,sg,addr,amount,offset,align,reloff,nreloc,sf,r1,r2,r3=struct.unpack_from('<16s16sQQIIIIIIII',raw,at)
                require(sg.rstrip(b'\0')==name and addr>=va and addr+amount<=va+vs and nreloc==0 and reloff==0)
                sections.append({'name':sn.rstrip(b'\0'),'segment':segment,'va':addr,'size':amount,'offset':offset,'flags':sf,'r1':r1,'r2':r2})
        elif cmd in (2,0xb,0x80000034):
            require(cmd not in tables and length=={2:24,0xb:80,0x80000034:16}[cmd])
            tables[cmd]=struct.unpack_from('<'+'I'*((length-8)//4),raw,cursor+8)
        elif cmd in (0x22,0x80000022):
            # The recipe uses only eager chained fixups. A second binder must
            # not rewrite a checked slot or its executable stub.
            require(False)
        elif cmd in (0xc,0x80000018,0x8000001f,0x80000023):
            require(length>=24);offset=struct.unpack_from('<I',raw,cursor+8)[0];require(24<=offset<length)
            imports.append((cmd,cstring(cursor+offset,cursor+length)))
        cursor+=length
    require(cursor==32+size and set(tables)=={2,0xb,0x80000034})
    text=[s for s in segments if s['name']==b'__TEXT'];link=[s for s in segments if s['name']==b'__LINKEDIT']
    require(len(text)==len(link)==1 and text[0]['fo']==0 and text[0]['prot']==5 and link[0]['prot']==1)
    base=text[0]['va'];link=link[0]
    def link_region(offset,length):return region(offset,length,link['fo'],link['fo']+link['fs'])
    symoff,nsyms,stroff,strsize=tables[2];dy=tables[0xb];fixoff,fixsize=tables[0x80000034]
    require(0<nsyms<=1048576 and 0<strsize<=16*1024*1024 and 0<dy[13]<=1048576 and 28<=fixsize<=4*1024*1024)
    require(dy[14:]==(0,0,0,0))
    ranges=[(symoff,nsyms*16),(stroff,strsize),(dy[12],dy[13]*4),(fixoff,fixsize)]
    for i,(offset,length)in enumerate(ranges):
        link_region(offset,length)
        for other,amount in ranges[:i]:require(offset+length<=other or other+amount<=offset)
    require(dy[4]+dy[5]<=nsyms)
    stubs=[s for s in sections if s['name']==b'__stubs'and s['segment']is text[0]]
    require(len(stubs)==1);stub=stubs[0];stride=12 if arm else 6
    require(stub['flags']==0x80000408 and stub['r2']==stride and stub['size']%stride==0)
    require(stub['offset']>=32+size and stub['offset']-text[0]['fo']==stub['va']-base)
    region(stub['offset'],stub['size'],text[0]['fo'],text[0]['fo']+text[0]['fs'])
    require(stub['offset']<=entry and entry+stride<=stub['offset']+stub['size']and (entry-stub['offset'])%stride==0)
    address=stub['va']+entry-stub['offset'];code=region(entry,stride)
    if arm:
        adrp,ldr,branch=struct.unpack('<III',code)
        require(adrp&0x9f00001f==0x90000010 and ldr&0xffc003ff==0xf9400210 and branch==0xd61f0200)
        immediate=((adrp>>5)&0x7ffff)<<2|(adrp>>29)&3
        if immediate&0x100000:immediate-=0x200000
        pointer=(address&~0xfff)+(immediate<<12)+((ldr>>10)&0xfff)*8
    else:
        require(code[:2]==b'\xff\x25');pointer=address+6+struct.unpack_from('<i',code,2)[0]
    got=[s for s in sections if s['name']==b'__got'and s['flags']==6 and s['size']%8==0 and s['va']<=pointer and pointer+8<=s['va']+s['size']]
    require(len(got)==1);got=got[0];seg=got['segment'];slot=got['offset']+pointer-got['va']
    require(pointer%8==0 and seg['prot']==3 and seg['name']in(b'__DATA_CONST',b'__DATA')and got['offset']-seg['fo']==got['va']-seg['va'])
    region(got['offset'],got['size'],seg['fo'],seg['fo']+seg['fs'])
    def indirect(index):
        require(0<=index<dy[13]);value=struct.unpack_from('<I',raw,dy[12]+index*4)[0]
        require(value<nsyms and dy[4]<=value<dy[4]+dy[5]);return value
    symbol=indirect(stub['r1']+(entry-stub['offset'])//stride)
    require(indirect(got['r1']+(pointer-got['va'])//8)==symbol)
    index,ntype,nsect,desc,value=struct.unpack_from('<IBBHQ',raw,symoff+symbol*16)
    require(ntype==1 and nsect==0 and value==0 and desc&255==0 and index<strsize)
    cstring(stroff+index,stroff+strsize,ENTRY);ordinal=positive_library_ordinal(desc>>8,8,len(imports),require)
    require(imports[ordinal-1]==(0xc,FOUNDATION))
    header=struct.unpack_from('<7I',raw,fixoff);version,starts,impoff,names,nimports,fmt,symfmt=header
    require(version==0 and 28<=starts<impoff<names<fixsize and 1<=nimports<=65536 and fmt in (1,2,3)and symfmt==0)
    import_stride={1:4,2:8,3:16}[fmt];require(impoff+nimports*import_stride<=names)
    # Validate every write location, so an alternate chain cannot overwrite the
    # entry stub, headers, link tables, or the selected GOT slot a second time.
    starts_at=fixoff+starts;segcount=struct.unpack_from('<I',raw,starts_at)[0]
    require(segcount==len(segments)and starts+4+segcount*4<=impoff)
    blocks=[];nodes=0;found=None;page_size=16384 if arm else 4096
    for si,current_seg in enumerate(segments):
        offset=struct.unpack_from('<I',raw,starts_at+4+si*4)[0]
        if not offset:continue
        start=starts+offset;require(starts+4+segcount*4<=start and start+22<=impoff)
        total,page,ptrfmt,relative,maxptr,npages=struct.unpack_from('<IHHQIH',raw,fixoff+start)
        require(total>=22+npages*2 and start+total<=impoff and page==page_size and ptrfmt==2 and maxptr==0)
        require(npages>0 and relative==current_seg['va']-base and current_seg['prot']==3 and current_seg['name']in(b'__DATA_CONST',b'__DATA'))
        require((npages-1)*page<current_seg['fs'])
        for other,end in blocks:require(start+total<=other or end<=start)
        blocks.append((start,start+total))
        for pi in range(npages):
            first=struct.unpack_from('<H',raw,fixoff+start+22+pi*2)[0]
            if first==0xffff:continue
            require(first<page and first%8==0)
            at=current_seg['fo']+pi*page+first;end=min(current_seg['fo']+(pi+1)*page,current_seg['fo']+current_seg['fs'])
            while True:
                region(at,8,current_seg['fo']+pi*page,end);require(at%8==0)
                nodes+=1;require(nodes<=262144)
                word=struct.unpack_from('<Q',raw,at)[0]
                if word>>63:
                    require(word&0x0007ffff00000000==0 and word&0xffffff<nimports)
                else:require(word&0x0007f00000000000==0)
                if at==slot:
                    require(found is None and current_seg is seg and word>>63==1 and (word>>24)&255==0)
                    found=word&0xffffff
                step=(word>>51)&0xfff
                if not step:break
                require(step>=2 and step%2==0);at+=step*4
    require(found is not None)
    where=fixoff+impoff+found*import_stride
    if fmt in (1,2):
        item=struct.unpack_from('<I',raw,where)[0];lib=item&255;weak=(item>>8)&1;name=item>>9
        addend=0 if fmt==1 else struct.unpack_from('<i',raw,where+4)[0]
    else:
        item=struct.unpack_from('<Q',raw,where)[0];lib=item&65535;weak=(item>>16)&1;name=item>>32
        require(item&0xfffe0000==0);addend=struct.unpack_from('<q',raw,where+8)[0]
    lib=positive_library_ordinal(lib,8 if fmt in(1,2)else 16,len(imports),require)
    require(lib==ordinal and weak==0 and addend==0 and names+name<fixsize)
    cstring(fixoff+names+name,fixoff+fixsize,ENTRY)
    return {'profile':'foundation-nsextension-main-chained-v1','entry_offset':entry,'got_offset':slot,'binding_ordinal':ordinal}
