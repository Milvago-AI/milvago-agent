#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <libproc.h>
#include <errno.h>
#include <string.h>
#include "safari.h"
#include "application.h"

static BOOL sameFile(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_mode==b->st_mode
        && a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink
        && a->st_size==b->st_size && a->st_flags==b->st_flags && a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec
        && a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec && a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec
        && a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
}
// The only writable ancestor exception lives in application.c. Keep that
// retained, immutable outer bundle through the complete signature check.
static BOOL closeOwned(int *owner) {
    int fd=*owner;*owner=-1;
    if(fd<0 || close(fd)==0)return YES;
    mlv_application_invalidate();return NO;
}
static int protectedExecutable(const char *path,struct stat *identity,int *bundleAnchor,mlv_application_anchor **application) {
    int edition=mlv_application_safari_edition(path);
    if(edition<0 || !identity || !bundleAnchor || !application)return -1;
    mlv_application_anchor *outer=mlv_application_open((uint32_t)edition);
    if(!outer)return -1;
    int fd=fcntl(mlv_application_fd(outer),F_DUPFD_CLOEXEC,0),anchor=-1;
    static const char *parts[]={"Contents","PlugIns","Milvago Safari.appex","Contents","MacOS","milvago-safari-extension"};
    struct stat before,after;
    for(unsigned i=0;fd>=0;i++){
        if(fstat(fd,&before)!=0 || before.st_uid!=0 || (before.st_mode&06022)!=0
            || !mlv_safari_acl_deny_only(fd) || fstat(fd,&after)!=0 || !sameFile(&before,&after))break;
        if(i==sizeof(parts)/sizeof(parts[0])){
            if(!S_ISREG(before.st_mode) || before.st_nlink!=1 || (before.st_mode&0111)==0
                || before.st_size<=0 || before.st_size>64*1024*1024 || anchor<0
                || !mlv_application_recheck(outer))break;
            *bundleAnchor=anchor;*application=outer;*identity=before;return fd;
        }
        if(!S_ISDIR(before.st_mode))break;
        int child=openat(fd,parts[i],O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK
            |(i+1<sizeof(parts)/sizeof(parts[0])?O_DIRECTORY:0));
        if(child<0)break;
        // Transfer first: a failed close can already have released its number.
        int previous=fd;fd=child;
        if(!closeOwned(&previous))break;
        if(i==2){anchor=fcntl(fd,F_DUPFD_CLOEXEC,0);if(anchor<0)break;}
    }
    closeOwned(&anchor);closeOwned(&fd);mlv_application_close(outer);return -1;
}
static BOOL infoMatches(CFDictionaryRef info,NSString *executable,NSString *release,BOOL runtime) {
    if(!info || CFGetTypeID(info)!=CFDictionaryGetTypeID())return NO;
    CFTypeRef value=CFDictionaryGetValue(info,kSecCodeInfoMainExecutable);
    if(!value || CFGetTypeID(value)!=CFURLGetTypeID() || ![((__bridge NSURL *)value).path isEqualToString:executable])return NO;
    CFDictionaryRef plist=CFDictionaryGetValue(info,kSecCodeInfoPList);
    if(!plist || CFGetTypeID(plist)!=CFDictionaryGetTypeID())return NO;
    CFTypeRef version=CFDictionaryGetValue(plist,CFSTR("CFBundleShortVersionString"));
    if(!version || CFGetTypeID(version)!=CFStringGetTypeID() || ![(__bridge NSString *)version isEqualToString:release])return NO;
    if(runtime){
        CFTypeRef flags=CFDictionaryGetValue(info,kSecCodeInfoFlags);int32_t bits=0;
        if(!flags || CFGetTypeID(flags)!=CFNumberGetTypeID() || !CFNumberGetValue(flags,kCFNumberSInt32Type,&bits)
            || !(bits&kSecCodeSignatureRuntime))return NO;
    }
    return YES;
}
int32_t mlv_safari_check_identity(const char *path,const char *rule,const char *version) {
    int fd=-1,again=-1,bundleFD=-1,currentBundle=-1;int32_t result=1;SecCodeRef running=NULL;SecStaticCodeRef installed=NULL;
    SecRequirementRef requirement=NULL;CFDictionaryRef dynamicInfo=NULL,staticInfo=NULL;
    mlv_application_anchor *application=NULL,*reopenedApplication=NULL;
    @autoreleasepool {
        @try {
            if(geteuid()==0 || geteuid()==(uid_t)-1 || getuid()!=geteuid() || !path || !rule || !version)return 1;
            char actual[PROC_PIDPATHINFO_MAXSIZE]={0};
            int length=proc_pidpath(getpid(),actual,sizeof(actual));
            if(length<=0 || length>=sizeof(actual) || !memchr(actual,0,sizeof(actual)) || strcmp(actual,path)!=0)return 1;
            NSString *executable=[[NSString alloc]initWithUTF8String:path];
            NSString *text=[[NSString alloc]initWithUTF8String:rule],*release=[[NSString alloc]initWithUTF8String:version];
            if(!executable || !text || !release)return 1;
            struct stat initial,final,current,initialBundle,finalBundle,reopenedBundle,initialApplication,finalApplication,reopenedIdentity;
            fd=protectedExecutable(path,&initial,&bundleFD,&application);
            if(fd<0 || fstat(bundleFD,&initialBundle)!=0 || !mlv_safari_tree(bundleFD,0)
                || fstat(mlv_application_fd(application),&initialApplication)!=0)return 1;
            if(SecRequirementCreateWithString((__bridge CFStringRef)text,kSecCSDefaultFlags,&requirement)!=errSecSuccess
                || SecCodeCopySelf(kSecCSDefaultFlags,&running)!=errSecSuccess
                || SecCodeCheckValidity(running,kSecCSDefaultFlags,requirement)!=errSecSuccess
                || SecCodeCopySigningInformation(running,kSecCSSigningInformation,&dynamicInfo)!=errSecSuccess
                || !infoMatches(dynamicInfo,executable,release,YES))return 1;
            NSURL *bundle=[[[[NSURL fileURLWithPath:executable]URLByDeletingLastPathComponent]URLByDeletingLastPathComponent]URLByDeletingLastPathComponent];
            if(SecStaticCodeCreateWithPath((__bridge CFURLRef)bundle,kSecCSDefaultFlags,&installed)!=errSecSuccess
                || SecStaticCodeCheckValidity(installed,kSecCSStrictValidate|kSecCSCheckAllArchitectures|kSecCSCheckNestedCode|kSecCSRestrictSymlinks,requirement)!=errSecSuccess
                || SecCodeCopySigningInformation(installed,kSecCSSigningInformation,&staticInfo)!=errSecSuccess
                || !infoMatches(staticInfo,executable,release,YES))return 1;
            CFTypeRef live=CFDictionaryGetValue(dynamicInfo,kSecCodeInfoUnique),disk=CFDictionaryGetValue(staticInfo,kSecCodeInfoUnique);
            if(!live || !disk || CFGetTypeID(live)!=CFDataGetTypeID() || CFGetTypeID(disk)!=CFDataGetTypeID()
                || !CFEqual(live,disk) || SecCodeCheckValidity(running,kSecCSDefaultFlags,requirement)!=errSecSuccess)return 1;
            again=protectedExecutable(path,&current,&currentBundle,&reopenedApplication);
            if(again>=0 && fstat(fd,&final)==0 && sameFile(&initial,&final) && sameFile(&initial,&current)
                && fstat(bundleFD,&finalBundle)==0 && fstat(currentBundle,&reopenedBundle)==0
                && sameFile(&initialBundle,&finalBundle) && sameFile(&initialBundle,&reopenedBundle)
                && mlv_safari_tree(bundleFD,0)
                && fstat(mlv_application_fd(application),&finalApplication)==0
                && fstat(mlv_application_fd(reopenedApplication),&reopenedIdentity)==0
                && sameFile(&initialApplication,&finalApplication) && sameFile(&initialApplication,&reopenedIdentity)
                && mlv_application_recheck(application) && mlv_application_recheck(reopenedApplication))result=0;
        } @catch(NSException *exception){(void)exception;result=1;}
        @finally {
            if(!closeOwned(&again))result=1;if(!closeOwned(&fd))result=1;
            if(!closeOwned(&bundleFD))result=1;if(!closeOwned(&currentBundle))result=1;
            if(!mlv_application_close(application))result=1;if(!mlv_application_close(reopenedApplication))result=1;
            if(dynamicInfo)CFRelease(dynamicInfo);if(staticInfo)CFRelease(staticInfo);
            if(requirement)CFRelease(requirement);if(installed)CFRelease(installed);if(running)CFRelease(running);
        }
    }
    return result;
}
