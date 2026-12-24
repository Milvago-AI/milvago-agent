"""Closed factory inputs and measured readonly tool contents, never provenance.

Expected tool hashes must come from independently approved parent inputs. This
module never silently replaces them with hashes of the current mounts. Image
identity and mount/sandbox enforcement remain the supervisor's responsibility.
"""
import hashlib,json,os,stat,time
from collections import deque

IMAGE='docker.io/library/rust@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55'
ROOTS={'clang':'/clang','sdk':'/apple-sdk','registry':'/registry','sysroot':'/cross-sysroot','rust':'/usr/local/rustup'}
TARGETS=['aarch64-apple-darwin','x86_64-apple-darwin']
ROLES=['agent','code-verifier','review','network-provider','containing-app','safari-extension']
IMPLEMENTATIONS=['scripts/build-macos-native.py','scripts/macos-firefox-signature.py','scripts/verify-macos-native.py','scripts/macos-build-capture.py',
    'scripts/macos-factory-recipe.py','scripts/assemble-safari-resources.py','scripts/plan-safari-resources.mjs','scripts/macos-artifact.py']
MAX_ENTRIES=200000
MAX_BYTES=8*1024*1024*1024
MAX_FILE=512*1024*1024

class Refused(ValueError):pass

def require(value):
    if not value:raise Refused('macOS factory recipe refused')

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def metadata(info):return tuple(getattr(info,k)for k in ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
def same(left,right):return type(left)is type(right)and (set(left)==set(right)and all(same(left[k],right[k])for k in left)if type(left)is dict else len(left)==len(right)and all(same(a,b)for a,b in zip(left,right))if type(left)is list else left==right)
def digest(value):require(type(value)is str and len(value)==64 and all(c in '0123456789abcdef'for c in value)and value!='0'*64)

def _name(value):
    require(type(value)is str and 0<len(value.encode('utf8'))<=255 and value not in ('.','..')and not any(ord(c)<32 or ord(c)==127 for c in value))

def _links_confined(nodes,budget):
    # Resolve against the captured closed namespace, processing '..' AFTER
    # preceding links. Lexically normalizing first can escape through a dir alias.
    for origin,value in nodes.items():
        budget()
        if value['type']!='link':continue
        pending=deque(origin.split('/'));resolved=[];links=0
        while pending:
            budget();part=pending.popleft()
            if part in ('','.'):continue
            if part=='..':require(resolved);resolved.pop();continue
            if resolved:require(nodes['/'.join(resolved)]['type']=='directory')
            candidate='/'.join([*resolved,part]);record=nodes.get(candidate)
            if record is None:
                # A dangling link cannot be used by the compiler. Still reject
                # syntactic escapes in the remainder of its unresolved target.
                resolved.append(part)
                for remaining in pending:
                    if remaining=='..':require(resolved);resolved.pop()
                    elif remaining not in ('','.'):resolved.append(remaining)
                break
            if record['type']=='link':
                links+=1;require(links<=40)
                target=record['target'];require(target and not target.startswith('/')and len(target.encode('utf8'))<=2048 and '\x00'not in target)
                pending.extendleft(reversed(target.split('/')))
            else:resolved.append(part)


def measure_tree(path,entry_limit=MAX_ENTRIES,byte_limit=MAX_BYTES,file_limit=MAX_FILE,seconds=120):
    """Hash a readonly closed tree without following SDK links or executing tools.

    Per-entry descriptor/name checks and a second namespace/metadata pass detect
    ordinary changes. They do not prove absence of hostile host ABA mutation.
    """
    require(type(entry_limit)is int and 0<entry_limit<=MAX_ENTRIES and type(byte_limit)is int and 0<byte_limit<=MAX_BYTES
        and type(file_limit)is int and 0<file_limit<=MAX_FILE and type(seconds)is int and 0<seconds<=120)
    begin=time.monotonic();nodes={};observed={};total=files=0
    def budget():require(time.monotonic()-begin<seconds)
    root=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        require(os.fstatvfs(root).f_flag&os.ST_RDONLY);initial=metadata(os.fstat(root))
        def walk(fd,prefix='',depth=0,verify=False):
            nonlocal total,files
            require(depth<=64);budget();found=set()
            with os.scandir(fd)as entries:
                names=[]
                for entry in entries:
                    _name(entry.name);require(len(names)<entry_limit);names.append(entry.name)
            for name in sorted(names):
                budget();relative=prefix+name;require(len(relative.encode('utf8'))<=2048)
                info=os.stat(name,dir_fd=fd,follow_symlinks=False);identity=metadata(info);found.add(relative)
                if verify:require(relative in observed and observed[relative]==identity)
                else:
                    require(len(nodes)<entry_limit);observed[relative]=identity
                if stat.S_ISDIR(info.st_mode):
                    child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        require(metadata(os.fstat(child))==identity and os.fstatvfs(child).f_flag&os.ST_RDONLY)
                        if not verify:nodes[relative]={'type':'directory','mode':stat.S_IMODE(info.st_mode)}
                        found.update(walk(child,relative+'/',depth+1,verify));require(metadata(os.fstat(child))==identity and os.fstatvfs(child).f_flag&os.ST_RDONLY)
                    finally:os.close(child)
                elif stat.S_ISLNK(info.st_mode):
                    target=os.readlink(name,dir_fd=fd);require(type(target)is str and len(target.encode('utf8'))<=2048)
                    if verify:require(nodes[relative]['target']==target)
                    else:nodes[relative]={'type':'link','target':target}
                else:
                    require(stat.S_ISREG(info.st_mode)and info.st_mode&0o6000==0 and info.st_nlink>=1 and 0<=info.st_size<=file_limit)
                    leaf=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        require(metadata(os.fstat(leaf))==identity and os.fstatvfs(leaf).f_flag&os.ST_RDONLY)
                        if not verify:
                            require(total+info.st_size<=byte_limit);total+=info.st_size;files+=1
                            h=hashlib.sha256();read=0
                            while True:
                                budget();raw=os.read(leaf,min(65536,info.st_size-read+1))
                                if not raw:break
                                read+=len(raw);require(read<=info.st_size);h.update(raw)
                            require(read==info.st_size)
                            nodes[relative]={'type':'file','mode':stat.S_IMODE(info.st_mode),'bytes':read,'sha256':h.hexdigest()}
                        require(metadata(os.fstat(leaf))==identity and os.fstatvfs(leaf).f_flag&os.ST_RDONLY)
                    finally:os.close(leaf)
                require(metadata(os.stat(name,dir_fd=fd,follow_symlinks=False))==identity)
            return found
        require(walk(root)==set(nodes)and files>0);_links_confined(nodes,budget)
        require(walk(root,verify=True)==set(nodes)and metadata(os.fstat(root))==initial and os.fstatvfs(root).f_flag&os.ST_RDONLY)
    finally:os.close(root)
    budget();raw=canonical(nodes);require(len(raw)<=64*1024*1024)
    result={'entries':len(nodes),'files':files,'bytes':total,'sha256':sha(b'milvago-native-readonly-tree-v1\0'+raw)};budget();return result


def measure_tools():
    result={name:measure_tree(path)for name,path in ROOTS.items()}
    require(sum(row['bytes']for row in result.values())<=MAX_BYTES)
    return result


def _tool_records(tools):
    require(type(tools)is dict and set(tools)==set(ROOTS))
    for row in tools.values():
        require(type(row)is dict and set(row)=={'entries','files','bytes','sha256'})
        require(type(row['entries'])is int and type(row['files'])is int and 0<row['files']<=row['entries']<=MAX_ENTRIES)
        require(type(row['bytes'])is int and 0<row['bytes']<=MAX_BYTES);digest(row['sha256'])
    require(sum(row['bytes']for row in tools.values())<=MAX_BYTES)


def describe(freeze,resource_freeze,plan,reservation,profile,approved_tools):
    """Construct DECLARED expectations after approval; never call to auto-repin."""
    _tool_records(approved_tools)
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    require(all(prefix+name in freeze['files'] for name in IMPLEMENTATIONS))
    implementations={name:freeze['files'][prefix+name]for name in IMPLEMENTATIONS}
    for value in implementations.values():digest(value)
    return {'schema':1,'kind':'macos-native-factory-recipe','execution_profile':'linux-aarch64-offline-thin-v1',
        'edition':freeze['edition'],'release':freeze['release'],'team_id':resource_freeze['team_id'],'source_sha256':freeze['source_sha256'],
        'inputs':{name:sha(canonical(value))for name,value in [('native_freeze',freeze),('resource_freeze',resource_freeze),('plan',plan),('reservation',reservation),('source_profile',profile)]},
        'implementations':implementations,'compiler_image':IMAGE,'sdk':{'canonical_name':'macosx26.5','minimum_macos':'15.0'},
        'targets':TARGETS.copy(),'roles':ROLES.copy(),'safari_pin_dependency':'inputs/safari-extension/all',
        'tools':json.loads(canonical(approved_tools))}


class VerifiedFactoryRecipe:
    """Content comparison result, not supervisor, source or signer authority."""
    __slots__=('_raw','_tools')
    def __new__(cls,*a,**k):raise TypeError('use actual recipe admission')
    def __setattr__(self,*a):raise TypeError('recipe result is immutable')
    def __init_subclass__(cls,**k):raise TypeError('recipe result cannot be subclassed')
    def digest(self):return sha(self._raw)
    def bytes(self):return self._raw
    def recheck(self):require(same(measure_tools(),json.loads(self._tools)))


def admit(value,freeze,resource_freeze,plan,reservation,profile):
    # Callers first validate actual frozen source/resources through the worker's
    # existing preflight. A structurally valid declaration alone is no authority.
    raw=canonical(value);require(0<len(raw)<=65536);owned=json.loads(raw)
    require(type(owned)is dict and 'tools'in owned);_tool_records(owned['tools'])
    expected=describe(freeze,resource_freeze,plan,reservation,profile,owned['tools'])
    require(same(owned,expected))
    actual=measure_tools();require(same(actual,owned['tools']))
    result=object.__new__(VerifiedFactoryRecipe);object.__setattr__(result,'_raw',raw);object.__setattr__(result,'_tools',canonical(actual));return result
