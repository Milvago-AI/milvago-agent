"""Trusted coordinator primitive: capture allowlisted bytes after sandbox exit.

No worker receipt, boolean or JSON field is a termination/signing authority.
The coordinator supplies a live trusted ownership/termination check and retains
both directory descriptors before exposing only the source scratch to the build.
"""
import ctypes
import errno
import hashlib
import os
import stat
import sys


class Refused(ValueError): pass
class CaptureIncomplete(Refused):
    """A partial destination must be reconciled; never accepted or overwritten."""


def require(value):
    if not value: raise Refused('artifact capture refused')


def metadata(info):
    return tuple(getattr(info,key) for key in ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))


def acl_safe(fd):
    if sys.platform.startswith('linux'):
        try: return not any(key in ('system.posix_acl_access','system.posix_acl_default') for key in os.listxattr(fd))
        except OSError as error: return error.errno in (errno.ENOTSUP,errno.EOPNOTSUPP)
    if sys.platform!='darwin': return False
    libc=ctypes.CDLL(None,use_errno=True)
    libc.acl_get_fd_np.argtypes=[ctypes.c_int,ctypes.c_int];libc.acl_get_fd_np.restype=ctypes.c_void_p
    libc.acl_valid.argtypes=[ctypes.c_void_p];libc.acl_valid.restype=ctypes.c_int
    libc.acl_get_entry.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.POINTER(ctypes.c_void_p)];libc.acl_get_entry.restype=ctypes.c_int
    libc.acl_get_tag_type.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_int)];libc.acl_get_tag_type.restype=ctypes.c_int
    libc.acl_free.argtypes=[ctypes.c_void_p];libc.acl_free.restype=ctypes.c_int
    ctypes.set_errno(0);acl=libc.acl_get_fd_np(fd,0x100)
    if not acl: return ctypes.get_errno()==errno.ENOENT
    valid=False
    try:
        if libc.acl_valid(acl)==0:
            for index in range(170):
                entry,tag=ctypes.c_void_p(),ctypes.c_int();ctypes.set_errno(0)
                result=libc.acl_get_entry(acl,0 if index==0 else -1,ctypes.byref(entry))
                if result==-1:
                    valid=ctypes.get_errno()==errno.EINVAL;break
                if result!=0 or index==169 or not entry.value or libc.acl_get_tag_type(entry,ctypes.byref(tag))!=0 or tag.value!=2:break
    finally:valid=libc.acl_free(acl)==0 and valid
    return valid


def parts(path):
    require(type(path)is str and 0<len(path.encode('utf8'))<=1024 and not path.startswith('/') and '\0'not in path)
    values=path.split('/');require(all(value not in ('','.','..') and len(value.encode('utf8'))<=255 for value in values))
    return values


def private(fd,uid):
    info=os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700 and acl_safe(fd))
    return info


def parent(root,path,uid,create=False):
    values=parts(path);fd=os.dup(root)
    try:
        private(fd,uid)
        for value in values[:-1]:
            if create:
                try:os.mkdir(value,0o700,dir_fd=fd)
                except FileExistsError:pass
            named=os.stat(value,dir_fd=fd,follow_symlinks=False)
            require(stat.S_ISDIR(named.st_mode))
            child=os.open(value,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            try:
                require(metadata(named)==metadata(os.fstat(child)))
                private(child,uid)
            except BaseException:os.close(child);raise
            previous=fd;fd=child
            os.close(previous)
        return fd,values[-1]
    except BaseException:os.close(fd);raise


def capture(source_root,destination_root,entries,ensure_stopped,source_uid=None,total_limit=256*1024*1024):
    """Copy declared files exclusively; return hashes, never a signing verdict.

    entries is a coordinator-created {source_relative: (dest_relative, byte_limit)}
    allowlist fixed before execution. Target JSON must not supply the allowlist,
    descriptors or ensure_stopped callable. Destination root is never mounted into
    the build. A failure leaves a partial private destination for reconciliation.
    """
    require(callable(ensure_stopped) and type(entries)is dict and 1<=len(entries)<=256)
    require(type(total_limit)is int and 1<=total_limit<=512*1024*1024)
    uid=os.geteuid()if source_uid is None else source_uid
    require(type(uid)is int and 0<=uid<2**32)
    private(source_root,uid);private(destination_root,os.geteuid())
    source_identity=os.fstat(source_root);destination_identity=os.fstat(destination_root)
    require((source_identity.st_dev,source_identity.st_ino)!=(destination_identity.st_dev,destination_identity.st_ino))
    names=set()
    for path,value in entries.items():
        parts(path);require(type(value)is tuple and len(value)==2);parts(value[0])
        require(value[0]not in names and type(value[1])is int and 1<=value[1]<=128*1024*1024)
        names.add(value[0])
    result={};total=0;started=False
    try:
        require(ensure_stopped()is None)
        for path,(destination,limit)in entries.items():
            require(ensure_stopped()is None)
            source_directory,leaf=parent(source_root,path,uid)
            source=None
            try:
                source=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=source_directory)
                before=os.fstat(source)
                require(stat.S_ISREG(before.st_mode) and before.st_uid==uid and before.st_nlink==1 and before.st_mode&0o7022==0 and 0<=before.st_size<=limit and acl_safe(source))
                require(total+before.st_size<=total_limit)
                chunks=[];size=0
                while True:
                    chunk=os.read(source,min(65536,limit-size+1))
                    if not chunk:break
                    size+=len(chunk);require(size<=limit and total+size<=total_limit);chunks.append(chunk)
                require(size==before.st_size and metadata(before)==metadata(os.fstat(source)))
                require(metadata(before)==metadata(os.stat(leaf,dir_fd=source_directory,follow_symlinks=False)))
                require(ensure_stopped()is None)
                raw=b''.join(chunks)
                started=True
                destination_directory,name=parent(destination_root,destination,os.geteuid(),True)
                output=None
                try:
                    output=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=destination_directory)
                    info=os.fstat(output);require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid() and acl_safe(output))
                    view=memoryview(raw)
                    while view:
                        count=os.write(output,view);require(count>0);view=view[count:]
                    os.fsync(output);require(os.fstat(output).st_size==len(raw))
                finally:
                    try:
                        if output is not None:os.close(output)
                    finally:os.close(destination_directory)
            finally:
                try:
                    if source is not None:os.close(source)
                finally:os.close(source_directory)
            total+=size;result[destination]={'bytes':size,'sha256':hashlib.sha256(raw).hexdigest()}
        require(ensure_stopped()is None)
        final_source=private(source_root,uid);final_destination=private(destination_root,os.geteuid())
        require((source_identity.st_dev,source_identity.st_ino)==(final_source.st_dev,final_source.st_ino))
        require((destination_identity.st_dev,destination_identity.st_ino)==(final_destination.st_dev,final_destination.st_ino))
        os.fsync(destination_root)
        return {'kind':'post-sandbox-byte-capture','files':result,'bytes':total,'signed':False,'source_provenance_verified':False,'installable':False}
    except BaseException as error:
        if started:raise CaptureIncomplete('partial artifact destination requires reconciliation')from error
        raise
