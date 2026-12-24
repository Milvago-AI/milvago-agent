/* macOS only. Include the real predicate and link the remaining native files. */
#include "../native/identity.c"
#include <assert.h>
#ifdef NDEBUG
#error Tests require assertions
#endif

int main(void){
    /* Exercise the descriptor reader with ordinary, local test metadata only. */
    char name[]="app-attributes-XXXXXX";
    assert(mkdtemp(name));
    int fd=open(name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    assert(fd>=0);
    for(int location=0;location<=5;location++)assert(delivery_root_xattrs(fd,location));
    assert(fsetxattr(fd,"test.milvago.x","a",1,0,XATTR_CREATE)==0);
    assert(flistxattr(fd,NULL,0,0)==sizeof("com.apple.macl"));
    for(int location=0;location<=5;location++)assert(!delivery_root_xattrs(fd,location));
    assert(fsetxattr(fd,"test.milvago.y","b",1,0,XATTR_CREATE)==0);
    assert(!delivery_root_xattrs(fd,0));
    assert(close(fd)==0 && rmdir(name)==0);

    static const char macl[]="com.apple.macl";
    static const char two[]="com.apple.macl\0next";
    static const char reversed[]="next\0com.apple.macl";
    static const char duplicate[]="com.apple.macl\0com.apple.macl";
    assert(delivery_root_names(0,macl,sizeof(macl)));
    for(int location=-1;location<=6;location++){
        if(location!=0)assert(!delivery_root_names(location,macl,sizeof(macl)));
        assert(!delivery_root_xattrs(-1,location));
    }
    assert(!delivery_root_names(0,NULL,sizeof(macl)));
    assert(!delivery_root_names(0,macl,-1));
    assert(!delivery_root_names(0,two,sizeof(two)));
    assert(!delivery_root_names(0,reversed,sizeof(reversed)));
    assert(!delivery_root_names(0,duplicate,sizeof(duplicate)));
    assert(!delivery_root_names(0,"com.apple.quarantine",sizeof("com.apple.quarantine")));
    for(size_t n=0;n<sizeof(macl);n++){
        assert(!delivery_root_names(0,macl,(ssize_t)n));
        char other[sizeof(macl)];
        memcpy(other,macl,sizeof(other));
        other[n]='X';
        assert(!delivery_root_names(0,other,sizeof(other)));
    }
    puts("PASS exact installed application root attribute and refusal cases");
    return 0;
}
