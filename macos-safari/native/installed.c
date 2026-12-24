#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include "safari.h"
#include "application.h"
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#ifdef __APPLE__
#include <sys/acl.h>
#else
#include <sys/xattr.h>
#endif

int32_t mlv_safari_acl_deny_only(int fd) {
#ifdef __APPLE__
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl)return errno==ENOENT;
    int32_t ok=0;
    if(acl_valid(acl)==0){
        for(unsigned i=0;i<=169;i++){
            acl_entry_t entry=NULL;errno=0;
            if(acl_get_entry(acl,i==0?ACL_FIRST_ENTRY:ACL_NEXT_ENTRY,&entry)!=0){ok=errno==EINVAL;break;}
            acl_tag_t tag=0;
            if(i==169 || !entry || acl_get_tag_type(entry,&tag)!=0 || tag!=ACL_EXTENDED_DENY)break;
        }
    }
    if(acl_free(acl)!=0)ok=0;return ok;
#else
    errno=0;
    return fgetxattr(fd,"system.posix_acl_access",NULL,0)<0
        && (errno==ENODATA || errno==ENOTSUP);
#endif
}
static int sameMetadata(const struct stat *a,const struct stat *b) {
#ifdef __APPLE__
#define MTIME st_mtimespec
#define CTIME st_ctimespec
#else
#define MTIME st_mtim
#define CTIME st_ctim
#endif
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_mode==b->st_mode
        && a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink
        && a->st_size==b->st_size
#ifdef __APPLE__
        && a->st_flags==b->st_flags
#endif
        && a->MTIME.tv_sec==b->MTIME.tv_sec && a->MTIME.tv_nsec==b->MTIME.tv_nsec
        && a->CTIME.tv_sec==b->CTIME.tv_sec && a->CTIME.tv_nsec==b->CTIME.tv_nsec;
}
typedef struct { size_t nodes;uint64_t bytes;uint32_t owner;dev_t device; } Tree;
static int checkedMetadata(int fd,Tree *tree,struct stat *out) {
    struct stat after;
    if(fstat(fd,out)!=0 || out->st_dev!=tree->device || out->st_uid!=tree->owner || (out->st_mode&06022)!=0
        || (!S_ISDIR(out->st_mode) && !S_ISREG(out->st_mode)) || !mlv_safari_acl_deny_only(fd)
        || fstat(fd,&after)!=0 || !sameMetadata(out,&after))return 0;
    return 1;
}
static int walkTree(int fd,unsigned depth,Tree *tree) {
    if(depth>32 || ++tree->nodes>4096)return 0;
    struct stat before,after;
    if(!checkedMetadata(fd,tree,&before))return 0;
    if(S_ISREG(before.st_mode)){
        if(before.st_nlink!=1 || before.st_size<0 || (uint64_t)before.st_size>64*1024*1024
            || tree->bytes>128*1024*1024-(uint64_t)before.st_size)return 0;
        tree->bytes+=(uint64_t)before.st_size;return 1;
    }
    int duplicate=openat(fd,".",O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK);if(duplicate<0)return 0;
    DIR *directory=fdopendir(duplicate);
    if(!directory){if(close(duplicate)!=0)mlv_application_invalidate();return 0;}
    int ok=1;
    while(ok){
        errno=0;struct dirent *entry=readdir(directory);
        if(!entry){ok=errno==0;break;}
        if(strcmp(entry->d_name,".")==0 || strcmp(entry->d_name,"..")==0)continue;
        struct stat named;
        if(fstatat(fd,entry->d_name,&named,AT_SYMLINK_NOFOLLOW)!=0
            || (!S_ISDIR(named.st_mode) && !S_ISREG(named.st_mode))){ok=0;break;}
        int child=openat(fd,entry->d_name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|(S_ISDIR(named.st_mode)?O_DIRECTORY:0));
        if(child<0){ok=0;break;}
        struct stat opened;
        ok=fstat(child,&opened)==0 && sameMetadata(&named,&opened) && walkTree(child,depth+1,tree);
        if(close(child)!=0){mlv_application_invalidate();ok=0;}
    }
    if(closedir(directory)!=0){mlv_application_invalidate();ok=0;}
    return ok && checkedMetadata(fd,tree,&after) && sameMetadata(&before,&after);
}
// The production identity check always supplies owner 0 and a protected,
// directory-relative bundle descriptor. Tests use a synthetic fixture owner.
int32_t mlv_safari_tree(int fd,uint32_t owner) {
    if(fd<0 || owner==UINT32_MAX)return 0;
    struct stat root;if(fstat(fd,&root)!=0 || !S_ISDIR(root.st_mode))return 0;
    Tree tree={0,0,owner,root.st_dev};return walkTree(fd,0,&tree);
}
