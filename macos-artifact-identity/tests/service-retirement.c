/* The qualification parent inserts the exact production marker predicate here.
 * The surrounding Darwin signature/APFS reader remains native qualification. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* PRODUCTION_RETIREMENT_PREDICATE */
/* PRODUCTION_RETIREMENT_SELECTOR */

int main(void){
    char path[]="/scratch/tmp/retirement-marker-XXXXXX";
    assert(mkdtemp(path));int parent=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);assert(parent>=0);
    const char *name="service-retirement.json";
    assert(application_not_retiring(parent));
    int file=openat(parent,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);assert(file>=0);
    assert(!application_not_retiring(parent));assert(!close(file));assert(!unlinkat(parent,name,0));
    assert(!mkdirat(parent,name,0700));assert(!application_not_retiring(parent));assert(!unlinkat(parent,name,AT_REMOVEDIR));
    assert(!symlinkat("absent-target",parent,name));assert(!application_not_retiring(parent));assert(!unlinkat(parent,name,0));
    assert(!mkfifoat(parent,name,0600));assert(!application_not_retiring(parent));assert(!unlinkat(parent,name,0));
    file=openat(parent,"owned-source",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);assert(file>=0);
    assert(!linkat(parent,"owned-source",parent,name,0));assert(!application_not_retiring(parent));assert(!unlinkat(parent,name,0));
    assert(!application_not_retiring(-1));assert(!application_not_retiring(file));
    assert(!fchmod(parent,0000));assert(!application_not_retiring(parent));assert(!fchmod(parent,0700));
    const char *extra_names[]={"provider-retirement.json",".provider-retirement.pending"};
    for(size_t i=0;i<2;i++){
        int child=openat(parent,extra_names[i],O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);assert(child>=0);
        assert(!application_not_retiring(parent));assert(!close(child));assert(!unlinkat(parent,extra_names[i],0));
        assert(!mkdirat(parent,extra_names[i],0700));assert(!application_not_retiring(parent));assert(!unlinkat(parent,extra_names[i],AT_REMOVEDIR));
        assert(!symlinkat("absent-target",parent,extra_names[i]));assert(!application_not_retiring(parent));assert(!unlinkat(parent,extra_names[i],0));
    }
    const char *legacy=application_retirement_marker_name(parent);assert(legacy&&!strcmp(legacy,"service-retirement.json"));
    int child=openat(parent,"provider-retirement.json",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);assert(child>=0);
    const char *preferred=application_retirement_marker_name(parent);assert(preferred&&!strcmp(preferred,"provider-retirement.json"));
    assert(strcmp(legacy,preferred));
    int pending=openat(parent,".provider-retirement.pending",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);assert(pending>=0);
    assert(!application_retirement_marker_name(parent));assert(!close(pending));assert(!unlinkat(parent,".provider-retirement.pending",0));
    assert(!close(child));assert(!unlinkat(parent,"provider-retirement.json",0));
    assert(strcmp(preferred,application_retirement_marker_name(parent)));
    assert(!application_retirement_marker_name(-1));
    assert(application_not_retiring(parent));assert(!close(file));assert(!unlinkat(parent,"owned-source",0));assert(!close(parent));assert(!rmdir(path));
    puts("RETIREMENT_NATIVE_MARKER_HELPER_OK:21");return 0;
}
