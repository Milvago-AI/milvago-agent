#define _DARWIN_C_SOURCE 1
#include "identity.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <sys/acl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <uuid/uuid.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_BYTES (128ULL*1024*1024)
#define ARM_CPU 0x0100000cU
#define INTEL_CPU 0x01000007U
typedef struct {int fd;struct stat identity;} anchor;

static int same(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid
        &&a->st_mode==b->st_mode&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size
        &&a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec&&a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec
        &&a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec&&a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
}
static int deny_only(int fd){
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl)return errno==ENOENT;
    int ok=0;
    if(acl_valid(acl)==0){
        for(unsigned i=0;i<170;i++){
            acl_entry_t entry=NULL;acl_tag_t tag=0;errno=0;
            int status=acl_get_entry(acl,i?ACL_NEXT_ENTRY:ACL_FIRST_ENTRY,&entry);
            if(status<0){ok=errno==EINVAL;break;}
            if(status!=0||i==169||!entry||acl_get_tag_type(entry,&tag)!=0||tag!=ACL_EXTENDED_DENY)break;
        }
    }
    return acl_free(acl)==0&&ok;
}
static int suffix(const char *text,const char *ending){size_t a=strlen(text),b=strlen(ending);return a>=b&&strcasecmp(text+a-b,ending)==0;}
static int allowed_component(const char *value){
    if(!value[0]||strcmp(value,".")==0||strcmp(value,"..")==0)return 0;
    return !(suffix(value,".app")||suffix(value,".appex")||suffix(value,".framework")||suffix(value,".xpc")||suffix(value,".bundle"));
}
static int readonly_apfs(int fd){struct statfs fs;return fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_RDONLY)&&memcmp(fs.f_fstypename,"apfs",5)==0;}
static int open_snapshot(const char *path,const char *binary,anchor nodes[33],size_t *count){
    size_t length=strnlen(path,1024);if(length<2||length>=1024||path[0]!='/')return 0;
    char names[1024];memcpy(names,path+1,length);char *cursor=names;
    nodes[0].fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);*count=nodes[0].fd>=0?1:0;
    if(!*count)return 0;
    for(;;){
        anchor *current=&nodes[*count-1];struct stat after;
        if(fstat(current->fd,&current->identity)!=0||current->identity.st_uid!=(uid_t)0&&current->identity.st_uid!=geteuid()
            ||current->identity.st_mode&0022||current->identity.st_mode&06000||!deny_only(current->fd)
            ||fstat(current->fd,&after)!=0||!same(&current->identity,&after))return 0;
        if(!cursor){
            char actual[1024]={0};
            return S_ISREG(after.st_mode)&&after.st_uid==geteuid()&&after.st_nlink==1
                &&(after.st_mode&07777)==0600&&after.st_size>32&&(uint64_t)after.st_size<=MAX_BYTES
                &&readonly_apfs(current->fd)&&fcntl(current->fd,F_GETPATH,actual)==0
                &&strnlen(actual,sizeof(actual))<sizeof(actual)&&strcmp(actual,path)==0;
        }
        if(!S_ISDIR(after.st_mode)||*count>=33)return 0;
        char *part=strsep(&cursor,"/");if(!allowed_component(part))return 0;
        if(!cursor&&strcmp(part,binary)!=0)return 0;
        int child=openat(current->fd,part,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(cursor?O_DIRECTORY:0));
        if(child<0)return 0;
        nodes[*count].fd=child;(*count)++;
    }
}
static int stable(anchor nodes[33],size_t count,const char *path){
    struct stat now;char actual[1024]={0};
    for(size_t i=0;i<count;i++)if(fstat(nodes[i].fd,&now)!=0||!same(&nodes[i].identity,&now)||!deny_only(nodes[i].fd))return 0;
    return count>0&&readonly_apfs(nodes[count-1].fd)&&fcntl(nodes[count-1].fd,F_GETPATH,actual)==0
        &&strnlen(actual,sizeof(actual))<sizeof(actual)&&strcmp(actual,path)==0;
}
static int exact_read(int fd,void *buffer,size_t size,uint64_t offset){
    size_t done=0;while(done<size){ssize_t got=pread(fd,(char *)buffer+done,size-done,(off_t)(offset+done));if(got<0&&errno==EINTR)continue;if(got<=0)return 0;done+=(size_t)got;}return 1;
}
static int hash_file(int fd,uint64_t bytes,uint8_t output[32]){
    CC_SHA256_CTX context;uint8_t buffer[65536];if(CC_SHA256_Init(&context)!=1)return 0;
    uint64_t offset=0;while(offset<bytes){size_t amount=(size_t)(bytes-offset);if(amount>sizeof(buffer))amount=sizeof(buffer);
        if(!exact_read(fd,buffer,amount,offset)||CC_SHA256_Update(&context,buffer,(CC_LONG)amount)!=1)return 0;offset+=amount;}
    return CC_SHA256_Final(output,&context)==1;
}
static int string_equal(CFTypeRef value,const char *expected){
    char actual[1024];size_t length=strlen(expected);
    return value&&CFGetTypeID(value)==CFStringGetTypeID()&&length<sizeof(actual)&&CFStringGetLength(value)==(CFIndex)length
        &&CFStringGetCString(value,actual,sizeof(actual),kCFStringEncodingUTF8)&&strcmp(actual,expected)==0;
}
static CFTypeRef get(CFDictionaryRef dictionary,CFStringRef key){return CFDictionaryGetValue(dictionary,key);}
static int number(CFTypeRef value,uint32_t *out){
    int64_t number=-1;if(!value||CFGetTypeID(value)!=CFNumberGetTypeID()||CFNumberIsFloatType(value)
        ||!CFNumberGetValue(value,kCFNumberSInt64Type,&number)||number<0||number>UINT32_MAX)return 0;*out=(uint32_t)number;return 1;
}
static int nonzero(const uint8_t *bytes,size_t count){uint8_t bits=0;for(size_t i=0;i<count;i++)bits|=bytes[i];return bits!=0;}
// The profile is a closed coordinator expectation, never a signed-file claim.
// Bundle profiles have distinct closed interfaces, never standalone Agent APIs.
static const char *role(const mlv_identity_expected *expected){return expected->profile==5?"safari-extension":expected->profile==4?"network-proxy":expected->profile==3?"review":expected->profile==2?"code-verifier":"agent";}
static int code_identifier(const mlv_identity_expected *expected,char identifier[96]){
    if(!expected||expected->edition>1||expected->profile>6)return 0;
    const char *edition=expected->edition?"commercial":"community";
    int n=expected->profile==6?snprintf(identifier,96,"ai.milvago.%s",edition):snprintf(identifier,96,"ai.milvago.%s.%s",edition,role(expected));
    return n>0&&n<96;
}
static int exact_strings(CFTypeRef value,const char *const *strings,CFIndex count){
    if(!value||CFGetTypeID(value)!=CFArrayGetTypeID()||CFArrayGetCount(value)!=count)return 0;
    for(CFIndex i=0;i<count;i++)if(!string_equal(CFArrayGetValueAtIndex(value,i),strings[i]))return 0;return 1;
}
static int provider_plist_matches(CFDictionaryRef plist,const mlv_identity_expected *expected){
    if(!plist||CFGetTypeID(plist)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(plist)!=15)return 0;
    const char *edition=expected->edition?"commercial":"community";char identifier[96];
    if(snprintf(identifier,sizeof(identifier),"ai.milvago.%s.network-proxy",edition)<0)return 0;
    const char *keys[]={"CFBundleIdentifier","CFBundleExecutable","CFBundleName","CFBundlePackageType","CFBundleShortVersionString","CFBundleVersion","MilvagoEdition","MilvagoSourceFreezeSHA256","CFBundleDisplayName","CFBundleDevelopmentRegion","LSMinimumSystemVersion","NSSystemExtensionUsageDescription"};
    const char *values[]={identifier,"milvago-network-proxy","Milvago","SYSX",expected->release,expected->release,edition,expected->source,"Milvago","en","15.0","Allow Milvago to apply your organization's rules to supported AI applications."};
    for(unsigned i=0;i<12;i++){CFStringRef key=CFStringCreateWithCString(NULL,keys[i],kCFStringEncodingASCII);if(!key)return 0;int ok=string_equal(get(plist,key),values[i]);CFRelease(key);if(!ok)return 0;}
    const char *platforms[]={"MacOSX"},*locales[]={"en","fr","es","pt-BR"};
    CFDictionaryRef extension=get(plist,CFSTR("NetworkExtension"));
    if(!exact_strings(get(plist,CFSTR("CFBundleSupportedPlatforms")),platforms,1)||!exact_strings(get(plist,CFSTR("CFBundleLocalizations")),locales,4)
        ||!extension||CFGetTypeID(extension)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(extension)!=1)return 0;
    CFDictionaryRef classes=get(extension,CFSTR("NEProviderClasses"));
    return classes&&CFGetTypeID(classes)==CFDictionaryGetTypeID()&&CFDictionaryGetCount(classes)==1
        &&string_equal(get(classes,CFSTR("com.apple.networkextension.app-proxy")),"MLVTransparentProxyProvider");
}
static int provider_entitlements(CFDictionaryRef value,const mlv_identity_expected *expected){
    if(!value||CFGetTypeID(value)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(value)!=6)return 0;
    const char *edition=expected->edition?"commercial":"community";char group[128],identifier[160];
    if(snprintf(group,sizeof(group),"%s.ai.milvago.%s",expected->team,edition)<0
        ||snprintf(identifier,sizeof(identifier),"%s.ai.milvago.%s.network-proxy",expected->team,edition)<0)return 0;
    const char *groups[]={group},*network[]={"app-proxy-provider-systemextension"};
    return get(value,CFSTR("com.apple.security.app-sandbox"))==kCFBooleanTrue
        &&get(value,CFSTR("com.apple.security.network.client"))==kCFBooleanTrue
        &&exact_strings(get(value,CFSTR("com.apple.security.application-groups")),groups,1)
        &&exact_strings(get(value,CFSTR("com.apple.developer.networking.networkextension")),network,1)
        &&string_equal(get(value,CFSTR("com.apple.application-identifier")),identifier)
        &&string_equal(get(value,CFSTR("com.apple.developer.team-identifier")),expected->team);
}
static int safari_plist_matches(CFDictionaryRef plist,const mlv_identity_expected *expected){
    if(!plist||CFGetTypeID(plist)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(plist)!=10)return 0;
    char identifier[96];if(snprintf(identifier,sizeof(identifier),"ai.milvago.%s.safari-extension",expected->edition?"commercial":"community")<0)return 0;
    const char *keys[]={"CFBundleIdentifier","CFBundleName","CFBundleDisplayName","CFBundleExecutable","CFBundlePackageType","CFBundleShortVersionString","CFBundleVersion","CFBundleDevelopmentRegion","LSMinimumSystemVersion"};
    const char *values[]={identifier,"Milvago Browser","Milvago Browser","milvago-safari-extension","XPC!",expected->release,expected->release,"en","15.0"};
    for(unsigned i=0;i<9;i++){CFStringRef key=CFStringCreateWithCString(NULL,keys[i],kCFStringEncodingASCII);if(!key)return 0;int ok=string_equal(get(plist,key),values[i]);CFRelease(key);if(!ok)return 0;}
    CFDictionaryRef extension=get(plist,CFSTR("NSExtension"));
    return extension&&CFGetTypeID(extension)==CFDictionaryGetTypeID()&&CFDictionaryGetCount(extension)==2
        &&string_equal(get(extension,CFSTR("NSExtensionPointIdentifier")),"com.apple.Safari.web-extension")
        &&string_equal(get(extension,CFSTR("NSExtensionPrincipalClass")),"MLVSafariRequestHandler");
}
static int safari_entitlements(CFDictionaryRef value,const mlv_identity_expected *expected){
    if(!value||CFGetTypeID(value)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(value)!=2)return 0;
    char browser[128];int n=snprintf(browser,sizeof(browser),"%s.ai.milvago.%s.browser",expected->team,expected->edition?"commercial":"community");
    const char *groups[]={browser};
    return n>0&&n<(int)sizeof(browser)&&get(value,CFSTR("com.apple.security.app-sandbox"))==kCFBooleanTrue
        &&exact_strings(get(value,CFSTR("com.apple.security.application-groups")),groups,1);
}
static int plist_matches(CFDictionaryRef plist,const mlv_identity_expected *expected){
    if(expected->profile==6){
        char identifier[96];if(!code_identifier(expected,identifier)||!plist||CFGetTypeID(plist)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(plist)!=12)return 0;
        const char *keys[]={"CFBundleIdentifier","CFBundleName","CFBundleDisplayName","CFBundleExecutable","CFBundlePackageType","CFBundleShortVersionString","CFBundleVersion","CFBundleDevelopmentRegion","LSMinimumSystemVersion","NSPrincipalClass","NSSystemExtensionUsageDescription"};
        const char *values[]={identifier,"Milvago Browser","Milvago Browser","milvago-safari-app","APPL",expected->release,expected->release,"en","15.0","NSApplication","Allow Milvago to apply your organization's rules to supported AI applications."};
        for(unsigned i=0;i<11;i++){CFStringRef key=CFStringCreateWithCString(NULL,keys[i],kCFStringEncodingASCII);if(!key)return 0;int ok=string_equal(get(plist,key),values[i]);CFRelease(key);if(!ok)return 0;}
        const char *locales[]={"en","fr","es","pt-BR"};return exact_strings(get(plist,CFSTR("CFBundleLocalizations")),locales,4);
    }
    if(expected->profile==5)return safari_plist_matches(plist,expected);
    if(expected->profile==4)return provider_plist_matches(plist,expected);
    const char *edition=expected->edition?"commercial":"community";char identifier[96];
    if(!plist||CFGetTypeID(plist)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(plist)!=(expected->profile==3?13:8)
        ||snprintf(identifier,sizeof(identifier),"ai.milvago.%s.%s",edition,role(expected))<0)return 0;
    const char *keys[]={"CFBundleIdentifier","CFBundleExecutable","CFBundleName","CFBundlePackageType","CFBundleShortVersionString","CFBundleVersion","MilvagoEdition","MilvagoSourceFreezeSHA256"};
    const char *values[]={identifier,expected->binary,expected->profile==3?"Milvago Review":expected->profile==2?"Milvago Code Verifier":"Milvago Agent",expected->profile==3?"APPL":"TOOL",expected->release,expected->release,edition,expected->source};
    for(unsigned i=0;i<8;i++){CFStringRef key=CFStringCreateWithCString(NULL,keys[i],kCFStringEncodingASCII);if(!key)return 0;
        int ok=string_equal(get(plist,key),values[i]);CFRelease(key);if(!ok)return 0;}
    if(expected->profile!=3)return 1;
    return string_equal(get(plist,CFSTR("CFBundleDevelopmentRegion")),"en")
        &&string_equal(get(plist,CFSTR("LSMinimumSystemVersion")),"15.0")
        &&string_equal(get(plist,CFSTR("NSPrincipalClass")),"NSApplication")
        &&get(plist,CFSTR("LSUIElement"))==kCFBooleanTrue
        &&get(plist,CFSTR("LSMultipleInstancesProhibited"))==kCFBooleanFalse;
}
static int application_entitlements(CFDictionaryRef entitlements,const mlv_identity_expected *expected,const char *identifier){
    char application[128];int n=snprintf(application,sizeof(application),"%s.%s",expected->team,identifier);
    const char *network[]={"app-proxy-provider-systemextension"},*groups[]={application};
    return n>0&&n<(int)sizeof(application)&&entitlements&&CFGetTypeID(entitlements)==CFDictionaryGetTypeID()&&CFDictionaryGetCount(entitlements)==6
        &&string_equal(get(entitlements,CFSTR("com.apple.application-identifier")),application)
        &&string_equal(get(entitlements,CFSTR("com.apple.developer.team-identifier")),expected->team)
        &&exact_strings(get(entitlements,CFSTR("com.apple.security.application-groups")),groups,1)
        &&exact_strings(get(entitlements,CFSTR("com.apple.developer.networking.networkextension")),network,1)
        &&get(entitlements,CFSTR("com.apple.developer.system-extension.install"))==kCFBooleanTrue
        &&get(entitlements,CFSTR("com.apple.security.app-sandbox"))==kCFBooleanTrue;
}
static int metadata(CFDictionaryRef info,const mlv_identity_expected *expected,const char *path){
    const char *edition=expected->edition?"commercial":"community";char identifier[96];
    if(!code_identifier(expected,identifier))return 0;
    if(!string_equal(get(info,kSecCodeInfoIdentifier),identifier)||!string_equal(get(info,kSecCodeInfoTeamIdentifier),expected->team))return 0;
    CFTypeRef executable=get(info,kSecCodeInfoMainExecutable);CFStringRef actual=NULL;
    if(!executable||CFGetTypeID(executable)!=CFURLGetTypeID())return 0;
    actual=CFURLCopyFileSystemPath(executable,kCFURLPOSIXPathStyle);int same_path=string_equal(actual,path);if(actual)CFRelease(actual);if(!same_path)return 0;
    if(!plist_matches(get(info,kSecCodeInfoPList),expected))return 0;
    CFDictionaryRef entitlements=get(info,kSecCodeInfoEntitlementsDict);
    if(expected->profile==6)return application_entitlements(entitlements,expected,identifier);
    if(expected->profile==5)return safari_entitlements(entitlements,expected);
    if(expected->profile==4)return provider_entitlements(entitlements,expected);
    if(expected->profile==3){
        // An opaque entitlement blob is not evidence of an empty profile.
        if(!entitlements)return get(info,kSecCodeInfoEntitlements)==NULL;
        return CFGetTypeID(entitlements)==CFDictionaryGetTypeID()&&CFDictionaryGetCount(entitlements)==0;
    }
    if(!entitlements||CFGetTypeID(entitlements)!=CFDictionaryGetTypeID()||CFDictionaryGetCount(entitlements)!=1)return 0;
    if(expected->profile==2){
        CFTypeRef sandbox=get(entitlements,CFSTR("com.apple.security.app-sandbox"));
        return strcmp(expected->binary,"milvago-code-verifier")==0 && sandbox && CFGetTypeID(sandbox)==CFBooleanGetTypeID() && CFEqual(sandbox,kCFBooleanTrue);
    }
    CFArrayRef groups=get(entitlements,CFSTR("com.apple.security.application-groups"));
    if(!groups||CFGetTypeID(groups)!=CFArrayGetTypeID()||CFArrayGetCount(groups)!=(CFIndex)(expected->profile?2:1))return 0;
    char browser[128],proxy[128];snprintf(browser,sizeof(browser),"%s.ai.milvago.%s.browser",expected->team,edition);snprintf(proxy,sizeof(proxy),"%s.ai.milvago.%s",expected->team,edition);
    unsigned seen=0;for(CFIndex i=0;i<CFArrayGetCount(groups);i++){CFTypeRef group=CFArrayGetValueAtIndex(groups,i);unsigned bit=string_equal(group,browser)?1:expected->profile&&string_equal(group,proxy)?2:0;if(!bit||seen&bit)return 0;seen|=bit;}
    return seen==(expected->profile?3U:1U);
}
static int digest(CFDictionaryRef info,mlv_identity_slice *slice){
    CFDataRef unique=get(info,kSecCodeInfoUnique);CFArrayRef algorithms=get(info,kSecCodeInfoDigestAlgorithms),hashes=get(info,kSecCodeInfoCdHashes);
    if(!number(get(info,kSecCodeInfoFlags),&slice->flags)||!(slice->flags&kSecCodeSignatureRuntime)||slice->flags&kSecCodeSignatureAdhoc
        ||!number(get(info,kSecCodeInfoDigestAlgorithm),&slice->algorithm)||!(slice->algorithm==2||slice->algorithm==4)
        ||!unique||CFGetTypeID(unique)!=CFDataGetTypeID()||CFDataGetLength(unique)!=20
        ||!algorithms||CFGetTypeID(algorithms)!=CFArrayGetTypeID()||!hashes||CFGetTypeID(hashes)!=CFArrayGetTypeID())return 0;
    CFIndex count=CFArrayGetCount(algorithms);if(count<1||count>4||CFArrayGetCount(hashes)!=count)return 0;
    unsigned seen=0;int chosen=0;
    for(CFIndex i=0;i<count;i++){
        uint32_t algorithm=0;CFDataRef hash=CFArrayGetValueAtIndex(hashes,i);
        if(!number(CFArrayGetValueAtIndex(algorithms,i),&algorithm)||algorithm<1||algorithm>4||seen&(1U<<algorithm)
            ||!hash||CFGetTypeID(hash)!=CFDataGetTypeID()||CFDataGetLength(hash)!=20||!nonzero(CFDataGetBytePtr(hash),20))return 0;
        seen|=1U<<algorithm;if(algorithm==slice->algorithm){if(!CFEqual(hash,unique))return 0;chosen=1;}
    }
    if(!chosen)return 0;memcpy(slice->cdhash,CFDataGetBytePtr(unique),20);return nonzero(slice->cdhash,20);
}
static int embedded_matches(int fd,const mlv_identity_signature_info *signature,CFDictionaryRef info,const mlv_identity_slice *slice){
    CFDataRef cms=get(info,kSecCodeInfoCMS);
    if(!cms||CFGetTypeID(cms)!=CFDataGetTypeID()||CFDataGetLength(cms)!=(CFIndex)signature->cms_bytes)return 0;
    uint8_t *bytes=malloc(signature->cms_bytes);if(!bytes)return 0;
    int ok=exact_read(fd,bytes,signature->cms_bytes,signature->cms_offset)&&memcmp(bytes,CFDataGetBytePtr(cms),signature->cms_bytes)==0;
    free(bytes);if(!ok)return 0;
    for(uint32_t i=0;i<signature->count;i++){
        const mlv_identity_directory *directory=&signature->directories[i];
        if(directory->algorithm!=slice->algorithm)continue;
        if(directory->flags!=slice->flags||directory->bytes<44||directory->bytes>8*1024*1024)return 0;
        bytes=malloc(directory->bytes);if(!bytes)return 0;
        uint8_t hash[CC_SHA512_DIGEST_LENGTH];ok=exact_read(fd,bytes,directory->bytes,directory->offset);
        if(ok){
            if(slice->algorithm==2)ok=CC_SHA256(bytes,(CC_LONG)directory->bytes,hash)!=NULL;
            else if(slice->algorithm==4)ok=CC_SHA384(bytes,(CC_LONG)directory->bytes,hash)!=NULL;
            else ok=0;
        }
        free(bytes);return ok&&memcmp(hash,slice->cdhash,20)==0;
    }
    return 0;
}
static int offline_trust(CFDictionaryRef info){
    CFDataRef cms=get(info,kSecCodeInfoCMS);CFArrayRef certificates=get(info,kSecCodeInfoCertificates);
    if(!cms||CFGetTypeID(cms)!=CFDataGetTypeID()||CFDataGetLength(cms)<1||CFDataGetLength(cms)>1024*1024
        ||!certificates||CFGetTypeID(certificates)!=CFArrayGetTypeID()||CFArrayGetCount(certificates)<1||CFArrayGetCount(certificates)>8)return 0;
    for(CFIndex i=0;i<CFArrayGetCount(certificates);i++){CFTypeRef certificate=CFArrayGetValueAtIndex(certificates,i);if(!certificate||CFGetTypeID(certificate)!=SecCertificateGetTypeID())return 0;}
    SecPolicyRef signing=SecPolicyCreateWithProperties(kSecPolicyAppleCodeSigning,NULL),revocation=SecPolicyCreateRevocation(kSecRevocationNetworkAccessDisabled);
    SecTrustRef trust=NULL;CFArrayRef policies=NULL;CFErrorRef error=NULL;int ok=0;
    if(!signing||!revocation)goto done;
    const void *values[]={signing,revocation};policies=CFArrayCreate(NULL,values,2,&kCFTypeArrayCallBacks);if(!policies)goto done;
    // Do not mutate kSecCodeInfoTrust: the framework continues to own/use it.
    // This evaluates present local certificate trust, not historical timestamp
    // validity or fresh online revocation/notarization.
    if(SecTrustCreateWithCertificates(certificates,policies,&trust)!=errSecSuccess||!trust
        ||SecTrustSetNetworkFetchAllowed(trust,false)!=errSecSuccess)goto done;
    ok=SecTrustEvaluateWithError(trust,&error);
done:
    if(error)CFRelease(error);if(trust)CFRelease(trust);if(policies)CFRelease(policies);if(signing)CFRelease(signing);if(revocation)CFRelease(revocation);return ok;
}
static OSStatus code_for(CFURLRef url,uint32_t cpu,SecStaticCodeRef *out){
    int32_t architecture=(int32_t)cpu,sub=(int32_t)(cpu==ARM_CPU?0:3);CFNumberRef number=CFNumberCreate(NULL,kCFNumberSInt32Type,&architecture),variant=CFNumberCreate(NULL,kCFNumberSInt32Type,&sub);
    CFDictionaryRef attributes=NULL;OSStatus status=errSecAllocate;
    if(number&&variant){const void *keys[]={kSecCodeAttributeArchitecture,kSecCodeAttributeSubarchitecture},*values[]={number,variant};
        attributes=CFDictionaryCreate(NULL,keys,values,2,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
        if(attributes)status=SecStaticCodeCreateWithPathAndAttributes(url,kSecCSDefaultFlags,attributes,out);}
    if(attributes)CFRelease(attributes);if(number)CFRelease(number);if(variant)CFRelease(variant);return status;
}
static int checked(SecStaticCodeRef code,SecRequirementRef requirement,SecCSFlags flags){CFErrorRef error=NULL;OSStatus status=SecStaticCodeCheckValidityWithErrors(code,flags,requirement,&error);if(error)CFRelease(error);return status==errSecSuccess;}

static int32_t inspect_code(const char *code_path,const char *executable_path,int is_bundle,int fd,const mlv_identity_expected *expected,mlv_identity_observation *output){
    int32_t result=4;CFURLRef url=NULL;CFStringRef text=NULL;SecRequirementRef requirement=NULL;SecStaticCodeRef all=NULL;
    result=4;if(!mlv_identity_architectures(fd,expected))goto done;
    mlv_identity_signature_info signatures[2];memset(signatures,0,sizeof(signatures));result=2;
    for(uint32_t i=0;i<expected->count;i++)if(!mlv_identity_signature(fd,expected,expected->cpus[i],&signatures[i]))goto done;
    result=2;char rule[512],identifier[96];if(!code_identifier(expected,identifier))goto done;
    int length=snprintf(rule,sizeof(rule),"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"%s\" and identifier \"%s\"",expected->team,identifier);
    if(length<1||(size_t)length>=sizeof(rule))goto done;
    text=CFStringCreateWithCString(NULL,rule,kCFStringEncodingASCII);url=CFURLCreateFromFileSystemRepresentation(NULL,(const UInt8 *)code_path,(CFIndex)strlen(code_path),is_bundle);
    if(!text||!url||SecRequirementCreateWithString(text,kSecCSDefaultFlags,&requirement)!=errSecSuccess||!requirement)goto done;
    // Only documented flags accepted by the public validity function. The
    // common TrustedAnchors bit is not accepted by all public implementations.
    SecCSFlags flags=kSecCSStrictValidate|kSecCSRestrictSymlinks|kSecCSNoNetworkAccess;
    if(is_bundle)flags|=kSecCSCheckNestedCode|kSecCSSingleThreaded;
    if(SecStaticCodeCreateWithPath(url,kSecCSDefaultFlags,&all)!=errSecSuccess||!all||!checked(all,requirement,flags|kSecCSCheckAllArchitectures))goto done;
    for(uint32_t i=0;i<expected->count;i++){
        SecStaticCodeRef code=NULL;CFDictionaryRef info=NULL;int ok=0;
        if(code_for(url,expected->cpus[i],&code)==errSecSuccess&&code&&checked(code,requirement,flags)
            &&SecCodeCopySigningInformation(code,kSecCSSigningInformation,&info)==errSecSuccess&&info
            &&CFGetTypeID(info)==CFDictionaryGetTypeID()&&CFDictionaryGetCount(info)<=64){
            output->slices[i].cpu=expected->cpus[i];
            ok=metadata(info,expected,executable_path)&&digest(info,&output->slices[i])
                &&embedded_matches(fd,&signatures[i],info,&output->slices[i])&&offline_trust(info)&&checked(code,requirement,flags);
        }
        if(info)CFRelease(info);if(code)CFRelease(code);if(!ok)goto done;
    }
    output->bytes=expected->bytes;memcpy(output->sha256,expected->sha256,32);output->count=expected->count;result=0;
done:
    if(all)CFRelease(all);if(requirement)CFRelease(requirement);if(text)CFRelease(text);if(url)CFRelease(url);
    if(result)memset(output,0,sizeof(*output));return result;
}

int32_t mlv_identity_inspect(const char *path,const mlv_identity_expected *expected,mlv_identity_observation *output){
    if(!path||!expected||!output||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1)return 1;
    memset(output,0,sizeof(*output));
    if(expected->edition>1||expected->profile>2||expected->count<1||expected->count>2||expected->bytes<33||expected->bytes>MAX_BYTES
        ||!memchr(expected->team,0,sizeof(expected->team))||!memchr(expected->binary,0,sizeof(expected->binary))
        ||!memchr(expected->release,0,sizeof(expected->release))||!memchr(expected->source,0,sizeof(expected->source)))return 3;
    for(uint32_t i=0;i<expected->count;i++)if(expected->cpus[i]!=ARM_CPU&&expected->cpus[i]!=INTEL_CPU||i&&expected->cpus[0]==expected->cpus[i])return 4;
    anchor nodes[33];memset(nodes,0,sizeof(nodes));size_t count=0;int32_t result=1;uint8_t before[32],after[32];
    if(!open_snapshot(path,expected->binary,nodes,&count))goto done;
    int fd=nodes[count-1].fd;
    if((uint64_t)nodes[count-1].identity.st_size!=expected->bytes||!hash_file(fd,expected->bytes,before)||memcmp(before,expected->sha256,32)!=0||!stable(nodes,count,path))goto done;
    result=inspect_code(path,path,0,fd,expected,output);if(result)goto done;
    result=1;if(!hash_file(fd,expected->bytes,after)||memcmp(before,after,32)!=0||!stable(nodes,count,path))goto done;
    output->bytes=expected->bytes;memcpy(output->sha256,after,32);output->count=expected->count;result=0;
done:
    // Never retry an ambiguous close or accept facts after a close error.
    while(count)if(close(nodes[--count].fd)!=0)result=1;
    if(result)memset(output,0,sizeof(*output));return result;
}

// Installed Root binaries have a separate contract and result type. Never
// weaken open_snapshot/stable or turn this result into a factory capture.
static int installed_stable(anchor nodes[33],size_t count,const char *path){
    struct stat now;char actual[1024]={0};
    for(size_t i=0;i<count;i++)if(fstat(nodes[i].fd,&now)||!same(&nodes[i].identity,&now)||!deny_only(nodes[i].fd))return 0;
    return count>0&&fcntl(nodes[count-1].fd,F_GETPATH,actual)==0&&strnlen(actual,sizeof(actual))<sizeof(actual)&&strcmp(actual,path)==0;
}
static int open_installed(const char *path,anchor nodes[33],size_t *count){
    size_t length=strnlen(path,1024);if(length<2||length>=1024||path[0]!='/')return 0;
    char names[1024];memcpy(names,path+1,length);char *cursor=names;
    nodes[0].fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);*count=nodes[0].fd>=0?1:0;if(!*count)return 0;
    for(;;){anchor *current=&nodes[*count-1];struct stat after;
        if(fstat(current->fd,&current->identity)||current->identity.st_uid!=0||current->identity.st_mode&06022||!deny_only(current->fd)
            ||fstat(current->fd,&after)||!same(&current->identity,&after))return 0;
        if(!cursor)return S_ISREG(after.st_mode)&&after.st_gid==0&&after.st_nlink==1&&(after.st_mode&07777)==0755&&after.st_size>32&&(uint64_t)after.st_size<=MAX_BYTES&&installed_stable(nodes,*count,path);
        if(!S_ISDIR(after.st_mode)||*count>=33)return 0;char *part=strsep(&cursor,"/");if(!allowed_component(part))return 0;
        int child=openat(current->fd,part,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(cursor?O_DIRECTORY:0));if(child<0)return 0;nodes[*count].fd=child;(*count)++;
    }
}
int32_t mlv_identity_inspect_installed(const mlv_identity_expected *expected,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(getuid()!=0||geteuid()!=0||!expected||expected->edition>1||!(expected->profile==1||expected->profile==2)||expected->count<1||expected->count>2||expected->bytes<33||expected->bytes>MAX_BYTES
        ||!memchr(expected->team,0,sizeof(expected->team))||!memchr(expected->binary,0,sizeof(expected->binary))||!memchr(expected->release,0,sizeof(expected->release))||!memchr(expected->source,0,sizeof(expected->source)))return 3;
    const char *binary=expected->profile==2?"milvago-code-verifier":expected->edition?"milvago-commercial-bridge":"milvago-browser-agent";
    if(strcmp(binary,expected->binary))return 3;
    for(uint32_t i=0;i<expected->count;i++)if((expected->cpus[i]!=ARM_CPU&&expected->cpus[i]!=INTEL_CPU)||(i&&expected->cpus[0]==expected->cpus[i]))return 4;
    char path[256];int length=snprintf(path,sizeof(path),"/Library/Application Support/Milvago/%s/bin/%s",expected->edition?"commercial":"community",binary);if(length<1||(size_t)length>=sizeof(path))return 1;
    anchor nodes[33];memset(nodes,0,sizeof(nodes));size_t count=0;uint8_t before[32],after[32];int32_t result=1;
    if(!open_installed(path,nodes,&count))goto done;int fd=nodes[count-1].fd;
    if((uint64_t)nodes[count-1].identity.st_size!=expected->bytes||!hash_file(fd,expected->bytes,before)||memcmp(before,expected->sha256,32)||!installed_stable(nodes,count,path))goto done;
    result=inspect_code(path,path,0,fd,expected,output);if(result)goto done;
    result=1;if(!hash_file(fd,expected->bytes,after)||memcmp(before,after,32)||!installed_stable(nodes,count,path))goto done;
    output->bytes=expected->bytes;memcpy(output->sha256,after,32);output->count=expected->count;result=0;
done:
    while(count)if(close(nodes[--count].fd))result=1;if(result)memset(output,0,sizeof(*output));return result;
}

// A distinct private Root intake; installed/factory openers stay unchanged.
static int open_binary_source(const char *path,anchor nodes[33],size_t *count){
    size_t length=strnlen(path,1024);if(length<2||length>=1024||path[0]!='/')return 0;
    char names[1024];memcpy(names,path+1,length);char *cursor=names;
    nodes[0].fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);*count=nodes[0].fd>=0?1:0;if(!*count)return 0;
    for(;;){anchor *current=&nodes[*count-1];struct stat after;
        if(fstat(current->fd,&current->identity)||current->identity.st_uid!=0||current->identity.st_mode&06022||!deny_only(current->fd)
            ||fstat(current->fd,&after)||!same(&current->identity,&after))return 0;
        if(!cursor)return *count==8&&S_ISREG(after.st_mode)&&after.st_gid==0&&after.st_nlink==1&&(after.st_mode&07777)==0600
            &&after.st_size>32&&(uint64_t)after.st_size<=MAX_BYTES&&installed_stable(nodes,*count,path);
        // The fixed path below places installation and binary-source at these
        // depths. Both are private before any incoming file is inspected.
        if(!S_ISDIR(after.st_mode)||*count>=33||((*count==6||*count==7)&&(after.st_gid!=0||(after.st_mode&07777)!=0700)))return 0;
        char *part=strsep(&cursor,"/");if(!allowed_component(part))return 0;
        int child=openat(current->fd,part,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(cursor?O_DIRECTORY:0));if(child<0)return 0;nodes[*count].fd=child;(*count)++;
    }
}
int32_t mlv_identity_inspect_binary_source(const mlv_identity_expected *expected,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(getuid()!=0||geteuid()!=0||!expected||expected->edition>1||!(expected->profile==1||expected->profile==2)||expected->count<1||expected->count>2||expected->bytes<33||expected->bytes>MAX_BYTES
        ||!memchr(expected->team,0,sizeof(expected->team))||!memchr(expected->binary,0,sizeof(expected->binary))||!memchr(expected->release,0,sizeof(expected->release))||!memchr(expected->source,0,sizeof(expected->source)))return 3;
    const char *binary=expected->profile==2?"milvago-code-verifier":expected->edition?"milvago-commercial-bridge":"milvago-browser-agent";
    if(strcmp(binary,expected->binary))return 3;
    for(uint32_t i=0;i<expected->count;i++)if((expected->cpus[i]!=ARM_CPU&&expected->cpus[i]!=INTEL_CPU)||(i&&expected->cpus[0]==expected->cpus[i]))return 4;
    char path[256];int length=snprintf(path,sizeof(path),"/Library/Application Support/Milvago/%s/installation/binary-source/%s",expected->edition?"commercial":"community",binary);if(length<1||(size_t)length>=sizeof(path))return 1;
    anchor nodes[33];memset(nodes,0,sizeof(nodes));size_t count=0;uint8_t before[32],after[32];int32_t result=1;
    if(!open_binary_source(path,nodes,&count))goto done;int fd=nodes[count-1].fd;
    if((uint64_t)nodes[count-1].identity.st_size!=expected->bytes||!hash_file(fd,expected->bytes,before)||memcmp(before,expected->sha256,32)||!installed_stable(nodes,count,path))goto done;
    result=inspect_code(path,path,0,fd,expected,output);if(result)goto done;
    result=1;if(!hash_file(fd,expected->bytes,after)||memcmp(before,after,32)||!installed_stable(nodes,count,path))goto done;
    output->bytes=expected->bytes;memcpy(output->sha256,after,32);output->count=expected->count;result=0;
done:
    while(count)if(close(nodes[--count].fd))result=1;if(result)memset(output,0,sizeof(*output));return result;
}

// Successor binaries use a distinct private tree. Existing installed and
// initial-source observers retain their fixed paths and depth checks.
static int open_release_binary(const char *path,mode_t mode,anchor nodes[33],size_t *count){
    size_t length=strnlen(path,1024);if(length<2||length>=1024||path[0]!='/')return 0;
    char names[1024];memcpy(names,path+1,length);char *cursor=names;
    nodes[0].fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);*count=nodes[0].fd>=0?1:0;if(!*count)return 0;
    for(;;){anchor *current=&nodes[*count-1];struct stat after;
        if(fstat(current->fd,&current->identity)||current->identity.st_uid!=0||current->identity.st_mode&06022||!deny_only(current->fd)
            ||fstat(current->fd,&after)||!same(&current->identity,&after))return 0;
        if(!cursor)return *count==9&&S_ISREG(after.st_mode)&&after.st_gid==0&&after.st_nlink==1&&(after.st_mode&07777)==mode
            &&after.st_size>32&&(uint64_t)after.st_size<=MAX_BYTES&&installed_stable(nodes,*count,path);
        if(!S_ISDIR(after.st_mode)||*count>=9||(*count>=6&&(after.st_gid!=0||(after.st_mode&07777)!=0700)))return 0;
        char *part=strsep(&cursor,"/");if(!allowed_component(part))return 0;
        int child=openat(current->fd,part,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(cursor?O_DIRECTORY:0));if(child<0)return 0;nodes[*count].fd=child;(*count)++;
    }
}
int32_t mlv_identity_inspect_release_binary(const mlv_identity_expected *expected,const mlv_release_location *location,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(getuid()!=0||geteuid()!=0||!expected||!mlv_release_location_valid(location)||expected->edition>1
        ||!(expected->profile==1||expected->profile==2)||expected->count<1||expected->count>2||expected->bytes<33||expected->bytes>MAX_BYTES
        ||!memchr(expected->team,0,sizeof(expected->team))||!memchr(expected->binary,0,sizeof(expected->binary))||!memchr(expected->release,0,sizeof(expected->release))||!memchr(expected->source,0,sizeof(expected->source)))return 3;
    const char *binary=expected->profile==2?"milvago-code-verifier":expected->edition?"milvago-commercial-bridge":"milvago-browser-agent";
    if(strcmp(binary,expected->binary))return 3;
    for(uint32_t i=0;i<expected->count;i++)if((expected->cpus[i]!=ARM_CPU&&expected->cpus[i]!=INTEL_CPU)||(i&&expected->cpus[0]==expected->cpus[i]))return 4;
    char path[256];if(!mlv_release_location_path(location,expected->edition,expected->profile==2?1:0,path,sizeof(path)))return 3;
    anchor nodes[33];memset(nodes,0,sizeof(nodes));size_t count=0;uint8_t before[32],after[32];int32_t result=1;
    if(!open_release_binary(path,location->stage==3?0500:0600,nodes,&count))goto done;int fd=nodes[count-1].fd;
    if((uint64_t)nodes[count-1].identity.st_size!=expected->bytes||!hash_file(fd,expected->bytes,before)||memcmp(before,expected->sha256,32)||!installed_stable(nodes,count,path))goto done;
    result=inspect_code(path,path,0,fd,expected,output);if(result)goto done;
    result=1;if(!hash_file(fd,expected->bytes,after)||memcmp(before,after,32)||!installed_stable(nodes,count,path))goto done;
    result=0;
done:
    while(count)if(close(nodes[--count].fd))result=1;if(result)memset(output,0,sizeof(*output));return result;
}

/* BEGIN RETAINED INSTALLED REVIEW: no factory/standalone opener is changed. */
typedef struct {
    mlv_installed_review_expected expected;
    char path[256];
    anchor roots[6];
    size_t count;
    int fds[8];
    struct stat identities[8];
    uint64_t sizes[5];
    uint8_t hashes[5][32];
} installed_review;
static int installed_review_expected(const mlv_installed_review_expected *e){
    if(!e||e->review.edition>1||e->review.profile!=3||e->verifier.profile!=2||e->review.count<1||e->review.count>2
        ||e->review.count!=e->verifier.count||e->review.edition!=e->verifier.edition)return 0;
    const mlv_identity_expected *items[]={&e->review,&e->verifier};
    for(unsigned i=0;i<2;i++){
        const mlv_identity_expected *p=items[i];
        if(p->bytes<33||p->bytes>MAX_BYTES||!memchr(p->team,0,sizeof(p->team))||!memchr(p->release,0,sizeof(p->release))
            ||!memchr(p->source,0,sizeof(p->source))||!memchr(p->binary,0,sizeof(p->binary))||!nonzero(p->sha256,32))return 0;
        for(uint32_t j=0;j<p->count;j++)if((p->cpus[j]!=ARM_CPU&&p->cpus[j]!=INTEL_CPU)||(j&&p->cpus[j]==p->cpus[0]))return 0;
    }
    return !strcmp(e->review.binary,"milvago-macos-review")&&!strcmp(e->verifier.binary,"milvago-code-verifier")
        &&!strcmp(e->review.team,e->verifier.team)&&!strcmp(e->review.release,e->verifier.release)
        &&!strcmp(e->review.source,e->verifier.source)&&!memcmp(e->review.cpus,e->verifier.cpus,sizeof(e->review.cpus));
}
static int installed_review_ancestor(const struct stat *old,const struct stat *now){
    /* The operation itself may add per-user resources beside this app. Retain
     * parent authority and exact names, not their incidental directory times. */
    return old->st_dev==now->st_dev&&old->st_ino==now->st_ino&&old->st_uid==now->st_uid
        &&old->st_gid==now->st_gid&&old->st_mode==now->st_mode&&S_ISDIR(now->st_mode);
}
static const char *installed_review_part(const installed_review *held,size_t index){
    const char *parts[]={"Library","Application Support","Milvago",held->expected.review.edition?"commercial":"community","Milvago Review.app"};
    return index<5?parts[index]:NULL;
}
int32_t mlv_identity_installed_review_check(void *handle){
    installed_review *held=handle;struct stat current,named;char path[1024]={0};
    if(!held||getuid()!=0||geteuid()!=0||held->count!=6)return 1;
    for(size_t i=0;i<held->count;i++){
        if(fstat(held->roots[i].fd,&current)||!deny_only(held->roots[i].fd)
            ||!(i==5?same(&held->roots[i].identity,&current):installed_review_ancestor(&held->roots[i].identity,&current)))return 1;
        if(i&&(fstatat(held->roots[i-1].fd,installed_review_part(held,i-1),&named,AT_SYMLINK_NOFOLLOW)
            ||!(i==5?same(&current,&named):installed_review_ancestor(&current,&named))))return 1;
    }
    int root=held->roots[5].fd;
    if(fcntl(root,F_GETPATH,path)||strnlen(path,sizeof(path))>=sizeof(path)||strcmp(path,held->path)
        ||flistxattr(root,NULL,0,0)!=0||!mlv_review_installed_tree_valid(root,held->fds))return 1;
    for(unsigned i=0;i<8;i++)if(fstat(held->fds[i],&current)||!same(&held->identities[i],&current)
        ||!deny_only(held->fds[i])||flistxattr(held->fds[i],NULL,0,0)!=0)return 1;
    return 0;
}
static int installed_review_hashes(installed_review *held){
    uint8_t hash[32];
    if(mlv_identity_installed_review_check(held))return 0;
    for(unsigned i=0;i<5;i++)if(!hash_file(held->fds[i+3],held->sizes[i],hash)||memcmp(hash,held->hashes[i],32))return 0;
    return mlv_identity_installed_review_check(held)==0;
}
int32_t mlv_identity_installed_review_revalidate(void *handle,mlv_identity_observation output[2]){
    if(!output)return 1;memset(output,0,2*sizeof(*output));
    installed_review *held=handle;uint8_t *info=NULL;CFDataRef data=NULL;CFPropertyListRef plist=NULL;int32_t result=1;
    if(!held||!installed_review_hashes(held))goto done;
    info=malloc((size_t)held->sizes[0]);if(!info||!exact_read(held->fds[3],info,(size_t)held->sizes[0],0))goto done;
    data=CFDataCreate(NULL,info,(CFIndex)held->sizes[0]);if(!data)goto done;
    plist=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);
    result=3;if(!plist_matches((CFDictionaryRef)plist,&held->expected.review)
        ||!mlv_review_info_matches(held->fds[4],&held->expected.review,info,(size_t)held->sizes[0]))goto done;
    char executable[384],verifier[384];
    int n=snprintf(executable,sizeof(executable),"%s/Contents/MacOS/milvago-macos-review",held->path);
    int m=snprintf(verifier,sizeof(verifier),"%s/Contents/MacOS/milvago-code-verifier",held->path);
    if(n<1||n>=(int)sizeof(executable)||m<1||m>=(int)sizeof(verifier))goto done;
    result=inspect_code(verifier,verifier,0,held->fds[5],&held->expected.verifier,&output[1]);if(result)goto done;
    /* This authenticates the resource envelope; no candidate resource hash is
     * promoted to an independently captured factory expectation. */
    result=inspect_code(held->path,executable,1,held->fds[4],&held->expected.review,&output[0]);if(result)goto done;
    result=installed_review_hashes(held)?0:1;
done:
    if(plist)CFRelease(plist);if(data)CFRelease(data);free(info);
    if(result)memset(output,0,2*sizeof(*output));return result;
}
int32_t mlv_identity_installed_review_close(void *handle){
    installed_review *held=handle;if(!held)return 1;int32_t result=mlv_review_delivery_tree_close(held->fds)?0:1;
    while(held->count)if(close(held->roots[--held->count].fd))result=1;
    free(held);return result;
}
int32_t mlv_identity_installed_review_open(const mlv_installed_review_expected *expected,void **handle,mlv_identity_observation output[2]){
    if(handle)*handle=NULL;if(output)memset(output,0,2*sizeof(*output));
    if(!handle||!output||getuid()!=0||geteuid()!=0||!installed_review_expected(expected))return 1;
    installed_review *held=calloc(1,sizeof(*held));if(!held)return 1;
    held->expected=*expected;for(unsigned i=0;i<8;i++)held->fds[i]=-1;int32_t result=1;
    int length=snprintf(held->path,sizeof(held->path),"/Library/Application Support/Milvago/%s/Milvago Review.app",expected->review.edition?"commercial":"community");
    if(length<1||(size_t)length>=sizeof(held->path))goto done;
    for(size_t i=0;i<6;i++){
        int fd=i?openat(held->roots[i-1].fd,installed_review_part(held,i-1),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
            :open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd<0)goto done;held->roots[i].fd=fd;held->count++;
        struct stat *identity=&held->roots[i].identity,after;
        if(fstat(fd,identity)||!S_ISDIR(identity->st_mode)||identity->st_uid!=0||(identity->st_mode&06022)||!deny_only(fd)
            ||fstat(fd,&after)||!same(identity,&after))goto done;
        if(i==5&&(identity->st_gid!=0||(identity->st_mode&07777)!=0755||flistxattr(fd,NULL,0,0)!=0))goto done;
    }
    if(!mlv_review_installed_tree_open(held->roots[5].fd,held->fds))goto done;
    for(unsigned i=0;i<8;i++)if(fstat(held->fds[i],&held->identities[i])||held->identities[i].st_dev!=held->roots[5].identity.st_dev)goto done;
    for(unsigned i=0;i<5;i++){
        held->sizes[i]=(uint64_t)held->identities[i+3].st_size;
        if(!hash_file(held->fds[i+3],held->sizes[i],held->hashes[i]))goto done;
    }
    if(held->sizes[1]!=expected->review.bytes||held->sizes[2]!=expected->verifier.bytes
        ||memcmp(held->hashes[1],expected->review.sha256,32)||memcmp(held->hashes[2],expected->verifier.sha256,32))goto done;
    result=mlv_identity_installed_review_revalidate(held,output);if(result)goto done;
    *handle=held;return 0;
done:
    if(mlv_identity_installed_review_close(held))result=1;memset(output,0,2*sizeof(*output));return result;
}
/* END RETAINED INSTALLED REVIEW */

/* BEGIN PRIVATE REVIEW SOURCE: distinct from installed/factory observations. */
typedef struct {
    mlv_installed_review_expected expected;
    char path[256];
    anchor roots[9];
    size_t count;
    int is_release;
    mlv_release_location release;
    int fds[8];
    struct stat identities[8];
    uint64_t sizes[5];
    uint8_t hashes[5][32];
} review_source;
static const char *review_source_part(const review_source *held,size_t index){
    const char *parts[]={"Library","Application Support","Milvago",held->expected.review.edition?"commercial":"community","installation","review-source","Milvago Review.app"};
    const char *release[]={"Library","Application Support","Milvago",held->expected.review.edition?"commercial":"community","installation",held->release.stage==1?"release-source":"release-staging",held->release.operation,"Milvago Review.app"};
    return held->is_release?(index<8?release[index]:NULL):(index<7?parts[index]:NULL);
}
int32_t mlv_identity_review_source_check(void *handle){
    review_source *held=handle;struct stat current,named;char path[1024]={0};
    if(!held||getuid()!=0||geteuid()!=0||held->count!=(held->is_release?9U:8U)||(held->is_release&&!mlv_release_location_valid(&held->release)))return 1;
    for(size_t i=0;i<held->count;i++){
        if(fstat(held->roots[i].fd,&current)||!deny_only(held->roots[i].fd)
            ||!(i+1==held->count?same(&held->roots[i].identity,&current):installed_review_ancestor(&held->roots[i].identity,&current)))return 1;
        if(i&&(fstatat(held->roots[i-1].fd,review_source_part(held,i-1),&named,AT_SYMLINK_NOFOLLOW)
            ||!(i+1==held->count?same(&current,&named):installed_review_ancestor(&current,&named))))return 1;
    }
    int root=held->roots[held->count-1].fd;
    if(fcntl(root,F_GETPATH,path)||strnlen(path,sizeof(path))>=sizeof(path)||strcmp(path,held->path)
        ||flistxattr(root,NULL,0,0)!=0||!mlv_review_source_tree_valid(root,held->fds))return 1;
    for(unsigned i=0;i<8;i++)if(fstat(held->fds[i],&current)||!same(&held->identities[i],&current)
        ||!deny_only(held->fds[i])||flistxattr(held->fds[i],NULL,0,0)!=0)return 1;
    return 0;
}
static int review_source_hashes(review_source *held){
    uint8_t hash[32];if(mlv_identity_review_source_check(held))return 0;
    for(unsigned i=0;i<5;i++)if(!hash_file(held->fds[i+3],held->sizes[i],hash)||memcmp(hash,held->hashes[i],32))return 0;
    return mlv_identity_review_source_check(held)==0;
}
int32_t mlv_identity_review_source_revalidate(void *handle,mlv_identity_observation output[2]){
    if(!output)return 1;memset(output,0,2*sizeof(*output));
    review_source *held=handle;uint8_t *info=NULL;CFDataRef data=NULL;CFPropertyListRef plist=NULL;int32_t result=1;
    if(!held||!review_source_hashes(held))goto done;
    info=malloc((size_t)held->sizes[0]);if(!info||!exact_read(held->fds[3],info,(size_t)held->sizes[0],0))goto done;
    data=CFDataCreate(NULL,info,(CFIndex)held->sizes[0]);if(!data)goto done;
    plist=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);
    result=3;if(!plist_matches((CFDictionaryRef)plist,&held->expected.review)
        ||!mlv_review_info_matches(held->fds[4],&held->expected.review,info,(size_t)held->sizes[0]))goto done;
    char executable[384],verifier[384];
    int n=snprintf(executable,sizeof(executable),"%s/Contents/MacOS/milvago-macos-review",held->path);
    int m=snprintf(verifier,sizeof(verifier),"%s/Contents/MacOS/milvago-code-verifier",held->path);
    if(n<1||n>=(int)sizeof(executable)||m<1||m>=(int)sizeof(verifier))goto done;
    result=inspect_code(verifier,verifier,0,held->fds[5],&held->expected.verifier,&output[1]);if(result)goto done;
    result=inspect_code(held->path,executable,1,held->fds[4],&held->expected.review,&output[0]);if(result)goto done;
    result=review_source_hashes(held)?0:1;
done:
    if(plist)CFRelease(plist);if(data)CFRelease(data);free(info);
    if(result)memset(output,0,2*sizeof(*output));return result;
}
int32_t mlv_identity_review_source_read(void *handle,uint32_t part,uint64_t offset,uint8_t *bytes,size_t capacity,size_t *read_bytes){
    if(read_bytes)*read_bytes=0;
    review_source *held=handle;
    if(!read_bytes||!bytes||!capacity||capacity>65536||part>4||!held||mlv_identity_review_source_check(held)
        ||offset>held->sizes[part])return 1;
    uint64_t remaining=held->sizes[part]-offset;size_t amount=remaining<capacity?(size_t)remaining:capacity;
    if(amount&&!exact_read(held->fds[part+3],bytes,amount,offset))return 1;
    if(mlv_identity_review_source_check(held))return 1;*read_bytes=amount;return 0;
}
int32_t mlv_identity_review_source_close(void *handle){
    review_source *held=handle;if(!held)return 1;int32_t result=mlv_review_delivery_tree_close(held->fds)?0:1;
    while(held->count)if(close(held->roots[--held->count].fd))result=1;free(held);return result;
}
static int32_t review_source_open(const mlv_installed_review_expected *expected,const mlv_release_location *location,void **handle,mlv_identity_observation output[2],mlv_identity_build_input parts[5]){
    if(handle)*handle=NULL;if(output)memset(output,0,2*sizeof(*output));if(parts)memset(parts,0,5*sizeof(*parts));
    if(!handle||!output||!parts||getuid()!=0||geteuid()!=0||!installed_review_expected(expected)||(location&&!mlv_release_location_valid(location)))return 1;
    review_source *held=calloc(1,sizeof(*held));if(!held)return 1;held->expected=*expected;
    for(unsigned i=0;i<8;i++)held->fds[i]=-1;int32_t result=1;
    if(location){held->is_release=1;held->release=*location;if(!mlv_release_location_path(location,expected->review.edition,2,held->path,sizeof(held->path)))goto done;}
    else{int length=snprintf(held->path,sizeof(held->path),"/Library/Application Support/Milvago/%s/installation/review-source/Milvago Review.app",expected->review.edition?"commercial":"community");
        if(length<1||(size_t)length>=sizeof(held->path))goto done;}
    for(size_t i=0;i<(held->is_release?9U:8U);i++){
        int fd=i?openat(held->roots[i-1].fd,review_source_part(held,i-1),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
            :open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd<0)goto done;held->roots[i].fd=fd;held->count++;
        struct stat *identity=&held->roots[i].identity,after;
        if(fstat(fd,identity)||!S_ISDIR(identity->st_mode)||identity->st_uid!=0||(identity->st_mode&06022)||!deny_only(fd)
            ||fstat(fd,&after)||!same(identity,&after))goto done;
        if(i>=5&&(identity->st_gid!=0||(identity->st_mode&07777)!=0700))goto done;
        if(i+1==(held->is_release?9U:8U)&&flistxattr(fd,NULL,0,0)!=0)goto done;
    }
    if(!mlv_review_source_tree_open(held->roots[held->count-1].fd,held->fds))goto done;
    for(unsigned i=0;i<8;i++)if(fstat(held->fds[i],&held->identities[i])||held->identities[i].st_dev!=held->roots[held->count-1].identity.st_dev)goto done;
    for(unsigned i=0;i<5;i++){
        held->sizes[i]=(uint64_t)held->identities[i+3].st_size;
        if(!hash_file(held->fds[i+3],held->sizes[i],held->hashes[i]))goto done;
    }
    if(held->sizes[1]!=expected->review.bytes||held->sizes[2]!=expected->verifier.bytes
        ||memcmp(held->hashes[1],expected->review.sha256,32)||memcmp(held->hashes[2],expected->verifier.sha256,32))goto done;
    result=mlv_identity_review_source_revalidate(held,output);if(result)goto done;
    for(unsigned i=0;i<5;i++){parts[i].bytes=held->sizes[i];memcpy(parts[i].sha256,held->hashes[i],32);}*handle=held;return 0;
done:
    if(mlv_identity_review_source_close(held))result=1;memset(output,0,2*sizeof(*output));return result;
}
int32_t mlv_identity_review_source_open(const mlv_installed_review_expected *expected,void **handle,mlv_identity_observation output[2],mlv_identity_build_input parts[5]){return review_source_open(expected,NULL,handle,output,parts);}
int32_t mlv_identity_release_review_open(const mlv_installed_review_expected *expected,const mlv_release_location *location,void **handle,mlv_identity_observation output[2],mlv_identity_build_input parts[5]){
    if(!location){if(handle)*handle=NULL;if(output)memset(output,0,2*sizeof(*output));if(parts)memset(parts,0,5*sizeof(*parts));return 1;}
    return review_source_open(expected,location,handle,output,parts);
}
/* END PRIVATE REVIEW SOURCE */

int32_t mlv_identity_inspect_build(const char *input_path,const char *signed_path,const mlv_identity_expected *expected,const mlv_identity_build_input *input,mlv_identity_observation *output){
    if(!output)return 1;
    memset(output,0,sizeof(*output));
    if(!input_path||!signed_path||!expected||!input||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1
        ||expected->count!=1||expected->bytes<64||expected->bytes>MAX_BYTES||input->bytes<64||input->bytes>MAX_BYTES
        ||!memchr(expected->binary,0,sizeof(expected->binary)))return 1;
    anchor unsigned_nodes[33],signed_nodes[33];size_t unsigned_count=0,signed_count=0;
    memset(unsigned_nodes,0,sizeof(unsigned_nodes));memset(signed_nodes,0,sizeof(signed_nodes));
    uint8_t input_hash[32],output_hash[32],again[32];int32_t result=1;
    if(!open_snapshot(input_path,expected->binary,unsigned_nodes,&unsigned_count)
        ||!open_snapshot(signed_path,expected->binary,signed_nodes,&signed_count))goto done;
    int in=unsigned_nodes[unsigned_count-1].fd,out=signed_nodes[signed_count-1].fd;
    if((uint64_t)unsigned_nodes[unsigned_count-1].identity.st_size!=input->bytes
        ||(uint64_t)signed_nodes[signed_count-1].identity.st_size!=expected->bytes
        ||(unsigned_nodes[unsigned_count-1].identity.st_dev==signed_nodes[signed_count-1].identity.st_dev
            &&unsigned_nodes[unsigned_count-1].identity.st_ino==signed_nodes[signed_count-1].identity.st_ino)
        ||!hash_file(in,input->bytes,input_hash)||memcmp(input_hash,input->sha256,32)
        ||!hash_file(out,expected->bytes,output_hash)||memcmp(output_hash,expected->sha256,32)
        ||!stable(unsigned_nodes,unsigned_count,input_path)||!stable(signed_nodes,signed_count,signed_path))goto done;
    if(!mlv_identity_signing_delta(in,out,expected->cpus[0],input->bytes,expected->bytes))goto done;
    result=mlv_identity_inspect(signed_path,expected,output);if(result)goto done;
    result=1;
    if(!hash_file(in,input->bytes,again)||memcmp(input_hash,again,32)
        ||!hash_file(out,expected->bytes,again)||memcmp(output_hash,again,32)
        ||!stable(unsigned_nodes,unsigned_count,input_path)||!stable(signed_nodes,signed_count,signed_path))goto done;
    result=0;
done:
    while(signed_count)if(close(signed_nodes[--signed_count].fd)!=0)result=1;
    while(unsigned_count)if(close(unsigned_nodes[--unsigned_count].fd)!=0)result=1;
    if(result)memset(output,0,sizeof(*output));return result;
}

static int open_bundle_root_named(const char *path,const char *bundle_name,anchor nodes[33],size_t *count){
    size_t length=strnlen(path,1024);if(length<2||length>=900||path[0]!='/')return 0;
    char names[1024];memcpy(names,path+1,length);char *cursor=names;
    nodes[0].fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);*count=nodes[0].fd>=0?1:0;
    if(!*count)return 0;
    for(;;){
        anchor *current=&nodes[*count-1];struct stat after;
        if(fstat(current->fd,&current->identity)||!S_ISDIR(current->identity.st_mode)
            ||(current->identity.st_uid!=0&&current->identity.st_uid!=geteuid())
            ||current->identity.st_mode&0022||current->identity.st_mode&06000||!deny_only(current->fd)
            ||fstat(current->fd,&after)||!same(&current->identity,&after))return 0;
        if(!cursor)return after.st_uid==geteuid()&&(after.st_mode&07777)==0700&&stable(nodes,*count,path);
        if(*count>=33)return 0;
        char *part=strsep(&cursor,"/");
        if(cursor?!allowed_component(part):strcmp(part,bundle_name)!=0)return 0;
        int child=openat(current->fd,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(child<0)return 0;nodes[*count].fd=child;(*count)++;
    }
}
static int open_bundle_root(const char *path,anchor nodes[33],size_t *count){return open_bundle_root_named(path,"Milvago Review.app",nodes,count);}
static int review_expected(const mlv_review_expected *e){
    if(!e||e->review.edition>1||e->review.profile!=3||e->verifier.profile!=2
        ||e->review.count<1||e->review.count>2||e->review.count!=e->verifier.count
        ||e->review.edition!=e->verifier.edition||e->info.bytes<1||e->info.bytes>65536
        ||e->seal.bytes<1||e->seal.bytes>2*1024*1024)return 0;
    const mlv_identity_expected *items[]={&e->review,&e->verifier};
    for(unsigned i=0;i<2;i++){
        const mlv_identity_expected *p=items[i];
        if(p->bytes<33||p->bytes>MAX_BYTES||!memchr(p->team,0,sizeof(p->team))
            ||!memchr(p->release,0,sizeof(p->release))||!memchr(p->source,0,sizeof(p->source))
            ||!memchr(p->binary,0,sizeof(p->binary))||!nonzero(p->sha256,32))return 0;
        for(uint32_t j=0;j<p->count;j++)if((p->cpus[j]!=ARM_CPU&&p->cpus[j]!=INTEL_CPU)||(j&&p->cpus[j]==p->cpus[0]))return 0;
    }
    return !strcmp(e->review.binary,"milvago-macos-review")&&!strcmp(e->verifier.binary,"milvago-code-verifier")
        &&!strcmp(e->review.team,e->verifier.team)&&!strcmp(e->review.release,e->verifier.release)
        &&!strcmp(e->review.source,e->verifier.source)&&!memcmp(e->review.cpus,e->verifier.cpus,sizeof(e->review.cpus))
        &&nonzero(e->info.sha256,32)&&nonzero(e->seal.sha256,32);
}
static int review_tree_stable_mode(int root,const int fds[7],const struct stat identities[7],int signed_tree){
    struct stat current;
    if(!(signed_tree?mlv_review_tree_valid(root,fds):mlv_review_unsigned_tree_valid(root,fds)))return 0;
    for(unsigned i=0;i<7;i++){
        if(!signed_tree&&(i==2||i==6))continue;
        if(fstat(fds[i],&current)||!same(&identities[i],&current)
            ||!readonly_apfs(fds[i])||!deny_only(fds[i])||flistxattr(fds[i],NULL,0,0)!=0)return 0;
    }
    return 1;
}
static int review_tree_stable(int root,const int fds[7],const struct stat identities[7]){return review_tree_stable_mode(root,fds,identities,1);}
int32_t mlv_identity_inspect_review_bundle(const char *path,const mlv_review_expected *expected,mlv_identity_observation output[2]){
    if(!output)return 1;memset(output,0,2*sizeof(*output));
    if(!path||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1||!review_expected(expected))return 1;
    anchor roots[33];size_t count=0;memset(roots,0,sizeof(roots));
    int fds[7];for(unsigned i=0;i<7;i++)fds[i]=-1;
    struct stat identities[7];uint8_t before[4][32],again[32];int32_t result=1;uint8_t *info=NULL;
    CFDataRef data=NULL;CFPropertyListRef plist=NULL;
    if(!open_bundle_root(path,roots,&count)||flistxattr(roots[count-1].fd,NULL,0,0)!=0
        ||!mlv_review_tree_open(roots[count-1].fd,fds))goto done;
    for(unsigned i=0;i<7;i++)if(fstat(fds[i],&identities[i])||identities[i].st_dev!=roots[count-1].identity.st_dev)goto done;
    uint64_t sizes[]={expected->info.bytes,expected->review.bytes,expected->verifier.bytes,expected->seal.bytes};
    const uint8_t *hashes[]={expected->info.sha256,expected->review.sha256,expected->verifier.sha256,expected->seal.sha256};
    for(unsigned i=0;i<4;i++)if((uint64_t)identities[i+3].st_size!=sizes[i]||!hash_file(fds[i+3],sizes[i],before[i])||memcmp(before[i],hashes[i],32))goto done;
    if(!review_tree_stable(roots[count-1].fd,fds,identities)||!stable(roots,count,path))goto done;
    info=malloc((size_t)expected->info.bytes);if(!info||!exact_read(fds[3],info,(size_t)expected->info.bytes,0))goto done;
    data=CFDataCreate(NULL,info,(CFIndex)expected->info.bytes);if(!data)goto done;
    plist=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);
    result=3;if(!plist_matches((CFDictionaryRef)plist,&expected->review)
        ||!mlv_review_info_matches(fds[4],&expected->review,info,(size_t)expected->info.bytes))goto done;
    char executable[1024],verifier[1024];
    int n=snprintf(executable,sizeof(executable),"%s/Contents/MacOS/milvago-macos-review",path);
    int m=snprintf(verifier,sizeof(verifier),"%s/Contents/MacOS/milvago-code-verifier",path);
    if(n<1||n>=(int)sizeof(executable)||m<1||m>=(int)sizeof(verifier))goto done;
    result=inspect_code(verifier,verifier,0,fds[5],&expected->verifier,&output[1]);if(result)goto done;
    result=inspect_code(path,executable,1,fds[4],&expected->review,&output[0]);if(result)goto done;
    result=1;
    for(unsigned i=0;i<4;i++)if(!hash_file(fds[i+3],sizes[i],again)||memcmp(before[i],again,32))goto done;
    if(!review_tree_stable(roots[count-1].fd,fds,identities)||!stable(roots,count,path)
        ||flistxattr(roots[count-1].fd,NULL,0,0)!=0)goto done;
    result=0;
done:
    if(plist)CFRelease(plist);if(data)CFRelease(data);free(info);
    if(!mlv_review_tree_close(fds))result=1;
    while(count)if(close(roots[--count].fd))result=1;
    if(result)memset(output,0,2*sizeof(*output));return result;
}

int32_t mlv_identity_inspect_review_build(const char *input_path,const char *signed_path,const mlv_review_expected *expected,const mlv_review_unsigned *input,mlv_identity_observation output[2]){
    if(!output)return 1;memset(output,0,2*sizeof(*output));
    if(!input_path||!signed_path||!input||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1
        ||!review_expected(expected)||expected->review.count!=1||input->info.bytes!=expected->info.bytes
        ||memcmp(input->info.sha256,expected->info.sha256,32)||input->review.bytes<64||input->verifier.bytes<64
        ||input->review.bytes>=expected->review.bytes||input->verifier.bytes>=expected->verifier.bytes
        ||!nonzero(input->review.sha256,32)||!nonzero(input->verifier.sha256,32))return 1;
    anchor roots[2][33];size_t counts[2]={0,0};memset(roots,0,sizeof(roots));
    int fds[2][7];for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<7;i++)fds[tree][i]=-1;
    struct stat identities[2][7];uint8_t before[2][4][32],again[32];int32_t result=1;
    if(!open_bundle_root(input_path,roots[0],&counts[0])||!open_bundle_root(signed_path,roots[1],&counts[1]))goto done;
    int in_root=roots[0][counts[0]-1].fd,out_root=roots[1][counts[1]-1].fd;
    if(roots[0][counts[0]-1].identity.st_dev==roots[1][counts[1]-1].identity.st_dev
        &&roots[0][counts[0]-1].identity.st_ino==roots[1][counts[1]-1].identity.st_ino)goto done;
    if(flistxattr(in_root,NULL,0,0)!=0||flistxattr(out_root,NULL,0,0)!=0
        ||!mlv_review_unsigned_tree_open(in_root,fds[0])||!mlv_review_tree_open(out_root,fds[1]))goto done;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<7;i++){
        if(!tree&&(i==2||i==6))continue;
        if(fstat(fds[tree][i],&identities[tree][i])||identities[tree][i].st_dev!=roots[tree][counts[tree]-1].identity.st_dev)goto done;
    }
    for(unsigned i=3;i<6;i++)for(unsigned j=3;j<7;j++)
        if(identities[0][i].st_dev==identities[1][j].st_dev&&identities[0][i].st_ino==identities[1][j].st_ino)goto done;
    uint64_t sizes[2][4]={{input->info.bytes,input->review.bytes,input->verifier.bytes,0},
        {expected->info.bytes,expected->review.bytes,expected->verifier.bytes,expected->seal.bytes}};
    const uint8_t *hashes[2][4]={{input->info.sha256,input->review.sha256,input->verifier.sha256,NULL},
        {expected->info.sha256,expected->review.sha256,expected->verifier.sha256,expected->seal.sha256}};
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<(tree?4:3);i++)
        if((uint64_t)identities[tree][i+3].st_size!=sizes[tree][i]||!hash_file(fds[tree][i+3],sizes[tree][i],before[tree][i])
            ||memcmp(before[tree][i],hashes[tree][i],32))goto done;
    if(!review_tree_stable_mode(in_root,fds[0],identities[0],0)||!review_tree_stable(out_root,fds[1],identities[1])
        ||!stable(roots[0],counts[0],input_path)||!stable(roots[1],counts[1],signed_path))goto done;
    int input_files[]={fds[0][3],fds[0][4],fds[0][5]},output_files[]={fds[1][3],fds[1][4],fds[1][5]};
    if(!mlv_review_bundle_delta(input_files,output_files,input,expected))goto done;
    result=mlv_identity_inspect_review_bundle(signed_path,expected,output);if(result)goto done;
    result=1;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<(tree?4:3);i++)
        if(!hash_file(fds[tree][i+3],sizes[tree][i],again)||memcmp(before[tree][i],again,32))goto done;
    if(!review_tree_stable_mode(in_root,fds[0],identities[0],0)||!review_tree_stable(out_root,fds[1],identities[1])
        ||!stable(roots[0],counts[0],input_path)||!stable(roots[1],counts[1],signed_path)
        ||flistxattr(in_root,NULL,0,0)!=0||flistxattr(out_root,NULL,0,0)!=0)goto done;
    result=0;
done:
    for(unsigned tree=0;tree<2;tree++){
        if(!mlv_review_tree_close(fds[tree]))result=1;
        while(counts[tree])if(close(roots[tree][--counts[tree]].fd))result=1;
    }
    if(result)memset(output,0,2*sizeof(*output));return result;
}

static int provider_expected(const mlv_provider_expected *e){
    if(!e||e->provider.edition>1||e->provider.profile!=4||e->provider.count<1||e->provider.count>2||e->provider.bytes<33||e->provider.bytes>MAX_BYTES
        ||!memchr(e->provider.team,0,sizeof(e->provider.team))||strlen(e->provider.team)!=10
        ||!memchr(e->provider.release,0,sizeof(e->provider.release))||!memchr(e->provider.source,0,sizeof(e->provider.source))
        ||!memchr(e->provider.binary,0,sizeof(e->provider.binary))||strcmp(e->provider.binary,"milvago-network-proxy")
        ||!nonzero(e->provider.sha256,32)||e->pins_size<1||e->pins_size>8192||e->pins.bytes!=e->pins_size)return 0;
    for(unsigned i=0;i<10;i++)if(!((e->provider.team[i]>='A'&&e->provider.team[i]<='Z')||(e->provider.team[i]>='0'&&e->provider.team[i]<='9')))return 0;
    for(uint32_t i=0;i<e->provider.count;i++)if((e->provider.cpus[i]!=ARM_CPU&&e->provider.cpus[i]!=INTEL_CPU)||(i&&e->provider.cpus[0]==e->provider.cpus[i]))return 0;
    const mlv_identity_build_input *parts[]={&e->info,&e->pins,&e->profile,&e->seal,&e->locales[0],&e->locales[1],&e->locales[2],&e->locales[3]};
    const uint64_t limits[]={65536,8192,1048576,2097152,4096,4096,4096,4096};uint64_t total=e->provider.bytes;
    for(unsigned i=0;i<8;i++){if(parts[i]->bytes<1||parts[i]->bytes>limits[i]||!nonzero(parts[i]->sha256,32))return 0;total+=parts[i]->bytes;}
    return total<=MAX_BYTES;
}
static int provider_tree_stable_mode(int root,const int fds[17],const struct stat identities[17],int signed_tree){
    if(!(signed_tree?mlv_provider_tree_valid(root,fds):mlv_provider_unsigned_tree_valid(root,fds))||!readonly_apfs(root)||!deny_only(root)||flistxattr(root,NULL,0,0)!=0)return 0;
    struct stat current;
    for(unsigned i=0;i<17;i++){
        if(!signed_tree&&(i==3||i==16))continue;
        if(fstat(fds[i],&current)||!same(&identities[i],&current)||!readonly_apfs(fds[i])||!deny_only(fds[i])||flistxattr(fds[i],NULL,0,0)!=0)return 0;
    }
    return 1;
}
static int provider_tree_stable(int root,const int fds[17],const struct stat identities[17]){return provider_tree_stable_mode(root,fds,identities,1);}
static int safari_expected(const mlv_safari_expected *e){
    if(!e||e->safari.edition>1||e->safari.profile!=5||e->safari.count<1||e->safari.count>2||e->safari.bytes<33||e->safari.bytes>MAX_BYTES
        ||!memchr(e->safari.team,0,sizeof(e->safari.team))||strlen(e->safari.team)!=10
        ||!memchr(e->safari.release,0,sizeof(e->safari.release))||!memchr(e->safari.source,0,sizeof(e->safari.source))
        ||!memchr(e->safari.binary,0,sizeof(e->safari.binary))||strcmp(e->safari.binary,"milvago-safari-extension")
        ||!nonzero(e->safari.sha256,32)||!e->pins_size||e->pins_size>16384)return 0;
    for(unsigned i=0;i<10;i++)if(!((e->safari.team[i]>='A'&&e->safari.team[i]<='Z')||(e->safari.team[i]>='0'&&e->safari.team[i]<='9')))return 0;
    for(uint32_t i=0;i<e->safari.count;i++)if((e->safari.cpus[i]!=ARM_CPU&&e->safari.cpus[i]!=INTEL_CPU)||(i&&e->safari.cpus[0]==e->safari.cpus[i]))return 0;
    if(!e->info.bytes||e->info.bytes>16384||!e->seal.bytes||e->seal.bytes>2097152||!nonzero(e->info.sha256,32)||!nonzero(e->seal.sha256,32))return 0;
    uint64_t resources=0;for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++){if(!e->resources[i].bytes||e->resources[i].bytes>2097152||!nonzero(e->resources[i].sha256,32))return 0;resources+=e->resources[i].bytes;}
    return resources<=16777216&&e->safari.bytes+e->info.bytes+e->seal.bytes+resources<=MAX_BYTES;
}
static int safari_stable_mode(int root,const int fds[MLV_SAFARI_NODES],const struct stat identities[MLV_SAFARI_NODES],int signed_tree){
    if(!(signed_tree?mlv_safari_tree_valid(root,fds):mlv_safari_unsigned_tree_valid(root,fds))||!readonly_apfs(root)||!deny_only(root)||flistxattr(root,NULL,0,0)!=0)return 0;
    struct stat current;for(unsigned i=0;i<MLV_SAFARI_NODES;i++){if(!signed_tree&&(i==3||i==MLV_SAFARI_SEAL_NODE))continue;
        if(fstat(fds[i],&current)||!same(&identities[i],&current)||!readonly_apfs(fds[i])||!deny_only(fds[i])||flistxattr(fds[i],NULL,0,0)!=0)return 0;
    }return 1;
}
static int safari_stable(int root,const int fds[MLV_SAFARI_NODES],const struct stat identities[MLV_SAFARI_NODES]){return safari_stable_mode(root,fds,identities,1);}
static int32_t safari_held_payload(const char *path,const int fds[MLV_SAFARI_NODES],const mlv_safari_expected *expected,mlv_identity_observation *output){
    int32_t result=1;uint8_t *info=NULL;CFDataRef data=NULL;CFPropertyListRef plist=NULL;
    info=malloc((size_t)expected->info.bytes);if(!info||!exact_read(fds[4],info,(size_t)expected->info.bytes,0))goto done;
    data=CFDataCreate(NULL,info,(CFIndex)expected->info.bytes);if(!data)goto done;
    plist=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);result=3;
    if(!safari_plist_matches((CFDictionaryRef)plist,&expected->safari)||!mlv_review_info_matches(fds[5],&expected->safari,info,(size_t)expected->info.bytes)
        ||!mlv_safari_entry_matches(fds[5],&expected->safari,expected->pins_bytes,expected->pins_size))goto done;
    char executable[1024];int n=snprintf(executable,sizeof(executable),"%s/Contents/MacOS/milvago-safari-extension",path);if(n<1||n>=(int)sizeof(executable))goto done;
    result=inspect_code(path,executable,1,fds[5],&expected->safari,output);if(result)goto done;
    result=0;
done:
    if(plist)CFRelease(plist);if(data)CFRelease(data);free(info);
    if(result)memset(output,0,sizeof(*output));return result;
}
static int32_t provider_held_payload(const char *path,const int fds[17],const mlv_provider_expected *expected,mlv_identity_observation *output){
    int32_t result=1;uint8_t *info=NULL,*pins=NULL;CFDataRef data=NULL;CFPropertyListRef plist=NULL;
    info=malloc((size_t)expected->info.bytes);pins=malloc(expected->pins_size);if(!info||!pins||!exact_read(fds[8],info,(size_t)expected->info.bytes,0)
        ||!exact_read(fds[10],pins,expected->pins_size,0)||memcmp(pins,expected->pins_bytes,expected->pins_size))goto done;
    data=CFDataCreate(NULL,info,(CFIndex)expected->info.bytes);if(!data)goto done;
    plist=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);result=3;
    if(!provider_plist_matches((CFDictionaryRef)plist,&expected->provider)||!mlv_review_info_matches(fds[9],&expected->provider,info,(size_t)expected->info.bytes))goto done;
    char executable[1024];int n=snprintf(executable,sizeof(executable),"%s/Contents/MacOS/milvago-network-proxy",path);if(n<1||n>=(int)sizeof(executable))goto done;
    result=inspect_code(path,executable,1,fds[9],&expected->provider,output);if(result)goto done;
    result=0;
done:
    if(plist)CFRelease(plist);if(data)CFRelease(data);free(info);free(pins);
    if(result)memset(output,0,sizeof(*output));return result;
}
int32_t mlv_identity_inspect_safari_bundle(const char *path,const mlv_safari_expected *expected,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(!path||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1||!safari_expected(expected))return 1;
    anchor roots[33];size_t count=0;memset(roots,0,sizeof(roots));int fds[MLV_SAFARI_NODES];for(unsigned i=0;i<MLV_SAFARI_NODES;i++)fds[i]=-1;
    struct stat identities[MLV_SAFARI_NODES];uint8_t before[MLV_SAFARI_FILES][32],again[32];uint64_t sizes[MLV_SAFARI_FILES];const uint8_t *hashes[MLV_SAFARI_FILES];
    sizes[0]=expected->info.bytes;hashes[0]=expected->info.sha256;sizes[1]=expected->safari.bytes;hashes[1]=expected->safari.sha256;
    for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++){sizes[i+2]=expected->resources[i].bytes;hashes[i+2]=expected->resources[i].sha256;}
    sizes[MLV_SAFARI_PAYLOADS]=expected->seal.bytes;hashes[MLV_SAFARI_PAYLOADS]=expected->seal.sha256;
    int32_t result=1;
    if(!open_bundle_root_named(path,"Milvago Safari.appex",roots,&count)||!mlv_safari_tree_open(roots[count-1].fd,fds))goto done;
    for(unsigned i=0;i<MLV_SAFARI_NODES;i++)if(fstat(fds[i],&identities[i]))goto done;
    for(unsigned i=0;i<MLV_SAFARI_FILES;i++)if((uint64_t)identities[i+4].st_size!=sizes[i]||!hash_file(fds[i+4],sizes[i],before[i])||memcmp(before[i],hashes[i],32))goto done;
    if(!safari_stable(roots[count-1].fd,fds,identities)||!stable(roots,count,path))goto done;
    result=safari_held_payload(path,fds,expected,output);if(result)goto done;
    result=1;for(unsigned i=0;i<MLV_SAFARI_FILES;i++)if(!hash_file(fds[i+4],sizes[i],again)||memcmp(before[i],again,32))goto done;
    if(!safari_stable(roots[count-1].fd,fds,identities)||!stable(roots,count,path))goto done;result=0;
done:
    if(!mlv_safari_tree_close(fds))result=1;while(count)if(close(roots[--count].fd))result=1;
    if(result)memset(output,0,sizeof(*output));return result;
}
static int application_expected(const mlv_application_expected *e){
    if(!e||!safari_expected(&e->safari)||!provider_expected(&e->provider))return 0;
    const mlv_identity_expected *a=&e->application,*children[]={&e->safari.safari,&e->provider.provider};
    if(a->profile!=6||a->edition>1||a->count!=1||a->bytes<33||a->bytes>67108864
        ||!memchr(a->team,0,sizeof(a->team))||!memchr(a->release,0,sizeof(a->release))
        ||!memchr(a->source,0,sizeof(a->source))||!memchr(a->binary,0,sizeof(a->binary))
        ||strcmp(a->binary,"milvago-safari-app")||!nonzero(a->sha256,32))return 0;
    for(unsigned i=0;i<2;i++){const mlv_identity_expected *b=children[i];
        if(a->edition!=b->edition||a->count!=b->count||strcmp(a->team,b->team)||strcmp(a->release,b->release)
            ||strcmp(a->source,b->source)||memcmp(a->cpus,b->cpus,sizeof(a->cpus))||b->bytes>67108864)return 0;
    }
    const mlv_identity_build_input *parts[]={&e->info,&e->profile,&e->seal,&e->locales[0],&e->locales[1],&e->locales[2],&e->locales[3],&e->locales[4],&e->locales[5],&e->locales[6],&e->locales[7]};
    uint64_t total=a->bytes;
    for(unsigned i=0;i<11;i++){uint64_t limit=i==0?65536:i==1?1048576:i==2?2097152:i%2?65536:4096;
        if(!parts[i]->bytes||parts[i]->bytes>limit||!nonzero(parts[i]->sha256,32))return 0;total+=parts[i]->bytes;}
    total+=e->safari.safari.bytes+e->safari.info.bytes+e->safari.seal.bytes;
    for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++)total+=e->safari.resources[i].bytes;
    total+=e->provider.provider.bytes+e->provider.info.bytes+e->provider.pins.bytes+e->provider.profile.bytes+e->provider.seal.bytes;
    for(unsigned i=0;i<4;i++)total+=e->provider.locales[i].bytes;
    return total<=MAX_BYTES;
}
static int application_stable_mode(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17],const int flat[MLV_APPLICATION_NODES],const struct stat identities[MLV_APPLICATION_NODES],int signed_tree){
    if(!(signed_tree?mlv_application_tree_valid(root,edition,app,safari,provider):mlv_application_unsigned_tree_valid(root,edition,app,safari,provider))||!readonly_apfs(root)||!deny_only(root)||flistxattr(root,NULL,0,0)!=0)return 0;
    struct stat current;
    for(unsigned i=0;i<MLV_APPLICATION_NODES;i++){if(flat[i]<0)continue;if(fstat(flat[i],&current)||!same(&identities[i],&current)||!readonly_apfs(flat[i])||!deny_only(flat[i])||flistxattr(flat[i],NULL,0,0)!=0)return 0;}
    return 1;
}
static int application_stable(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17],const int flat[MLV_APPLICATION_NODES],const struct stat identities[MLV_APPLICATION_NODES]){return application_stable_mode(root,edition,app,safari,provider,flat,identities,1);}
static int32_t application_held_payload(const char *path,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17],const mlv_application_expected *expected,mlv_identity_observation output[3]){
    int32_t result=1;uint8_t *info=NULL;CFDataRef data=NULL;CFPropertyListRef plist=NULL;
    if(!mlv_application_agent_pins_match(app[12],&expected->application,expected->root_agent_pins))goto done;
    info=malloc((size_t)expected->info.bytes);if(!info||!exact_read(app[11],info,(size_t)expected->info.bytes,0))goto done;
    data=CFDataCreate(NULL,info,(CFIndex)expected->info.bytes);if(!data)goto done;
    plist=CFPropertyListCreateWithData(NULL,data,kCFPropertyListImmutable,NULL,NULL);result=3;
    if(!plist_matches((CFDictionaryRef)plist,&expected->application)||!mlv_review_info_matches(app[12],&expected->application,info,(size_t)expected->info.bytes))goto done;
    char child[1024],executable[1024];int n=snprintf(child,sizeof(child),"%s/Contents/PlugIns/Milvago Safari.appex",path);if(n<1||n>=(int)sizeof(child))goto done;
    result=safari_held_payload(child,safari,&expected->safari,&output[1]);if(result)goto done;
    result=1;
    n=snprintf(child,sizeof(child),"%s/Contents/Library/SystemExtensions/ai.milvago.%s.network-proxy.systemextension",path,expected->application.edition?"commercial":"community");if(n<1||n>=(int)sizeof(child))goto done;
    result=provider_held_payload(child,provider,&expected->provider,&output[2]);if(result)goto done;
    result=1;
    n=snprintf(executable,sizeof(executable),"%s/Contents/MacOS/milvago-safari-app",path);if(n<1||n>=(int)sizeof(executable))goto done;
    result=inspect_code(path,executable,1,app[12],&expected->application,&output[0]);if(result)goto done;
    result=0;
done:
    if(plist)CFRelease(plist);if(data)CFRelease(data);free(info);
    if(result)memset(output,0,3*sizeof(*output));return result;
}
/* BEGIN RETAINED APPLICATION DELIVERY: independent of factory observations. */
typedef struct {
    mlv_installed_application_expected expected;
    anchor roots[9];size_t count;int location,broken;uid_t caller;mlv_release_location release;
    char path[256];int fds[MLV_DELIVERY_NODES],files[MLV_DELIVERY_FILES];struct stat identities[MLV_DELIVERY_NODES];
    mlv_identity_build_input parts[MLV_DELIVERY_FILES];
} application_delivery;
static int delivery_same(const struct stat *a,const struct stat *b){return same(a,b)&&a->st_flags==b->st_flags;}
static int delivery_ancestor(const struct stat *a,const struct stat *b){return installed_review_ancestor(a,b)&&a->st_flags==b->st_flags;}
static int delivery_kind(int location,int flag){int kind=mlv_application_delivery_kind(location);return kind>=0&&(kind&flag)!=0;}
static int delivery_source(int location){return delivery_kind(location,MLV_APPLICATION_LOCATION_SOURCE);}
static int delivery_release(int location){return delivery_kind(location,MLV_APPLICATION_LOCATION_RELEASE);}
static int delivery_staged(int location){return delivery_kind(location,MLV_APPLICATION_LOCATION_STAGED);}
static const char *delivery_component(const application_delivery *h,size_t i){
    const char *app=h->expected.roles[0].edition?"Milvago Enterprise.app":"Milvago Community.app";
    const char *source[]={"Library","Application Support","Milvago",h->expected.roles[0].edition?"commercial":"community","installation","application-source",app};
    const char *installed[]={"Applications",mlv_application_delivery_root_name(h->expected.roles[0].edition,h->location)};
    const char *release[]={"Library","Application Support","Milvago",h->expected.roles[0].edition?"commercial":"community","installation",h->release.stage==1?"release-source":"release-staging",h->release.operation,app};
    return delivery_release(h->location)?(i<8?release[i]:NULL):h->location==1?(i<7?source[i]:NULL):(i<2?installed[i]:NULL);
}
/* macOS can attach this name to the immutable installed app directory.
 * The value conveys no Milvago authority. All other locations and all
 * descendants still require an empty list. A list includes the final NUL. */
static int delivery_root_names(int location,const char *names,ssize_t length){
    static const char macl[]="com.apple.macl";
    return location==0&&names&&length==(ssize_t)sizeof(macl)&&!memcmp(names,macl,sizeof(macl));
}
static int delivery_root_xattrs(int fd,int location){
    char names[sizeof("com.apple.macl")]={0};
    ssize_t length=flistxattr(fd,NULL,0,0);
    if(length==0)return 1;
    if(location!=0||length!=(ssize_t)sizeof(names))return 0;
    return flistxattr(fd,names,sizeof(names),0)==length&&delivery_root_names(location,names,length);
}
static int delivery_metadata(int fd,size_t index,int location,struct stat *s){
    int source=delivery_source(location);struct stat after;struct statfs fs;int top=delivery_release(location)?index==8:source?index==7:index==2;
    if(mlv_application_delivery_kind(location)<0||fstat(fd,s)||!S_ISDIR(s->st_mode)||s->st_uid!=0||(s->st_mode&06002)||((source||index!=1)&&(s->st_mode&0020))
        ||!deny_only(fd)||fstatfs(fd,&fs)||memcmp(fs.f_fstypename,"apfs",5)||(fs.f_flags&MNT_IGNORE_OWNERSHIP))return 0;
    if(top&&(s->st_gid!=0||(s->st_mode&07777)!=(location==0?0755:0700)||s->st_flags!=(location==0?UF_IMMUTABLE:0)||!delivery_root_xattrs(fd,location)))return 0;
    if(source&&index>=5&&(s->st_gid!=0||(s->st_mode&07777)!=0700))return 0;
    return !fstat(fd,&after)&&delivery_same(s,&after);
}
int32_t mlv_identity_application_delivery_check(void *handle){
    application_delivery *h=handle;struct stat current,named;char path[1024]={0};
    if(!h||h->broken)return 1;
    if(mlv_application_delivery_kind(h->location)<0||getuid()!=h->caller||geteuid()!=h->caller||(h->location&&h->caller!=0)||h->count!=(delivery_release(h->location)?9U:h->location==1?8U:3U)||(delivery_release(h->location)&&(!mlv_release_location_valid(&h->release)||h->location!=(int)h->release.stage+2)))goto refuse;
    for(size_t i=0;i<h->count;i++){
        if(!delivery_metadata(h->roots[i].fd,i,h->location,&current)
            ||!(i+1==h->count?delivery_same(&h->roots[i].identity,&current):delivery_ancestor(&h->roots[i].identity,&current)))goto refuse;
        if(i&&(fstatat(h->roots[i-1].fd,delivery_component(h,i-1),&named,AT_SYMLINK_NOFOLLOW)
            ||!(i+1==h->count?delivery_same(&current,&named):delivery_ancestor(&current,&named))))goto refuse;
    }
    int root=h->roots[h->count-1].fd;
    if(fcntl(root,F_GETPATH,path)||strnlen(path,sizeof(path))>=sizeof(path)||strcmp(path,h->path)
        ||!(delivery_source(h->location)?mlv_application_source_tree_valid(root,h->expected.roles[0].edition,h->fds):delivery_staged(h->location)?mlv_application_staged_tree_valid(root,h->expected.roles[0].edition,h->fds):mlv_application_installed_tree_valid(root,h->expected.roles[0].edition,h->fds)))goto refuse;
    for(unsigned i=0;i<MLV_DELIVERY_NODES;i++){
        struct statfs fs;
        if(fstat(h->fds[i],&current)||!delivery_same(&h->identities[i],&current)||!deny_only(h->fds[i])||flistxattr(h->fds[i],NULL,0,0)!=0
            ||fstatfs(h->fds[i],&fs)||memcmp(fs.f_fstypename,"apfs",5)||(fs.f_flags&MNT_IGNORE_OWNERSHIP))goto refuse;
    }
    return 0;
refuse:h->broken=1;return 1;
}
static int delivery_hashes(application_delivery *h){
    uint8_t hash[32];if(mlv_identity_application_delivery_check(h))return 0;
    for(unsigned i=0;i<MLV_DELIVERY_FILES;i++)if(!hash_file(h->files[i],h->parts[i].bytes,hash)||memcmp(hash,h->parts[i].sha256,32)){h->broken=1;return 0;}
    return !mlv_identity_application_delivery_check(h);
}
static int delivery_pins(application_delivery *h,mlv_application_expected *payload){
    char pins[2][41];static const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<2;i++){for(unsigned j=0;j<20;j++){pins[i][j*2]=hex[h->expected.agent_pins[i][j]>>4];pins[i][j*2+1]=hex[h->expected.agent_pins[i][j]&15];}pins[i][40]=0;}
    const mlv_identity_expected *a=&h->expected.roles[0];const char *edition=a->edition?"commercial":"community";
    int s=snprintf((char *)payload->safari.pins_bytes,sizeof(payload->safari.pins_bytes),"{\"agent_cdhashes\":[\"%s\",\"%s\"],\"edition\":\"%s\",\"release\":\"%s\",\"schema\":1,\"team_id\":\"%s\"}",pins[0],pins[1],edition,a->release,a->team);
    int p=snprintf((char *)payload->provider.pins_bytes,sizeof(payload->provider.pins_bytes),"{\"agent\":{\"cdhashes\":[\"%s\",\"%s\"]},\"edition\":\"%s\",\"release\":\"%s\",\"schema\":1,\"team_id\":\"%s\"}",pins[0],pins[1],edition,a->release,a->team);
    if(s<1||s>=(int)sizeof(payload->safari.pins_bytes)||p<1||p>=(int)sizeof(payload->provider.pins_bytes)||(uint64_t)p!=h->parts[MLV_PROVIDER_FILE+2].bytes)return 0;
    payload->safari.pins_size=(uint32_t)s;payload->provider.pins_size=(uint32_t)p;return 1;
}
int32_t mlv_identity_application_delivery_revalidate(void *handle,mlv_identity_observation output[3]){
    if(!output)return 1;memset(output,0,3*sizeof(*output));application_delivery *h=handle;int32_t result=1;
    if(!h||!delivery_hashes(h))return 1;
    /* Only the three executable identities and Agent pins are independent
     * expectations. These resource measurements select retained bytes for the
     * metadata/seal verifier; they never escape as a factory observation. */
    mlv_application_expected *payload=calloc(1,sizeof(*payload));if(!payload){h->broken=1;return 1;}
    payload->application=h->expected.roles[0];payload->safari.safari=h->expected.roles[1];payload->provider.provider=h->expected.roles[2];
    if(!mlv_application_agent_pin_bytes(&payload->application,h->expected.selected_agent,payload->root_agent_pins))goto done;
    payload->info=h->parts[0];payload->profile=h->parts[2];payload->seal=h->parts[3];
    for(unsigned i=0;i<8;i++)payload->locales[i]=h->parts[4+i];
    payload->safari.info=h->parts[12];payload->safari.seal=h->parts[MLV_PROVIDER_FILE-1];for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++)payload->safari.resources[i]=h->parts[14+i];
    payload->provider.info=h->parts[MLV_PROVIDER_FILE];payload->provider.pins=h->parts[MLV_PROVIDER_FILE+2];payload->provider.profile=h->parts[MLV_PROVIDER_FILE+7];payload->provider.seal=h->parts[MLV_PROVIDER_FILE+8];
    for(unsigned i=0;i<4;i++)payload->provider.locales[i]=h->parts[MLV_PROVIDER_FILE+3+i];
    if(!delivery_pins(h,payload))goto done;
    result=application_held_payload(h->path,h->fds,h->fds+25,h->fds+MLV_PROVIDER_NODE,payload,output);if(result)goto done;
    result=2;for(unsigned i=0;i<3;i++){const mlv_identity_observation *o=&output[i];const mlv_identity_expected *e=&h->expected.roles[i];
        if(o->bytes!=e->bytes||memcmp(o->sha256,e->sha256,32)||o->count!=1||o->slices[0].cpu!=e->cpus[0]
            ||(o->slices[0].algorithm!=2&&o->slices[0].algorithm!=4)||(o->slices[0].flags&0x12000)!=0x12000||(o->slices[0].flags&2)
            ||memcmp(o->slices[0].cdhash,h->expected.cdhashes[i],20))goto done;
    }
    result=delivery_hashes(h)?0:1;
done:free(payload);if(result){h->broken=1;memset(output,0,3*sizeof(*output));}return result;
}
int32_t mlv_identity_application_delivery_close(void *handle){
    application_delivery *h=handle;if(!h)return 1;int32_t result=mlv_application_delivery_tree_close(h->fds)?0:1;
    while(h->count)if(close(h->roots[--h->count].fd))result=1;free(h);return result;
}
static int32_t delivery_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3],mlv_identity_build_input parts[MLV_DELIVERY_FILES],const mlv_release_location *release,int location){
    if(handle)*handle=NULL;if(output)memset(output,0,3*sizeof(*output));if(parts)memset(parts,0,MLV_DELIVERY_FILES*sizeof(*parts));
    if(!handle||!output||!mlv_installed_application_expected_valid(expected)||getuid()!=geteuid()||getuid()==(uid_t)-1||(location&&getuid()!=0)||mlv_application_delivery_kind(location)<0
        ||(delivery_release(location)?(!mlv_release_location_valid(release)||location!=(int)release->stage+2):release!=NULL))return 1;
    application_delivery *h=calloc(1,sizeof(*h));if(!h)return 1;h->location=location;h->caller=getuid();h->expected=*expected;
    for(unsigned i=0;i<MLV_DELIVERY_NODES;i++)h->fds[i]=-1;int32_t result=1;
    const char *app=expected->roles[0].edition?"Milvago Enterprise.app":"Milvago Community.app";
    int n=location==1?snprintf(h->path,sizeof(h->path),"/Library/Application Support/Milvago/%s/installation/application-source/%s",expected->roles[0].edition?"commercial":"community",app):snprintf(h->path,sizeof(h->path),"/Applications/%s",mlv_application_delivery_root_name(expected->roles[0].edition,location));
    if(delivery_release(location)){h->release=*release;if(!mlv_release_location_path(release,expected->roles[0].edition,3,h->path,sizeof(h->path)))goto done;}
    else if(n<1||n>=(int)sizeof(h->path))goto done;
    for(size_t i=0;i<(delivery_release(location)?9U:location==1?8U:3U);i++){
        int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
        int fd=i?openat(h->roots[i-1].fd,delivery_component(h,i-1),flags):open("/",flags);
        if(fd<0)goto done;h->roots[i].fd=fd;h->count++;
        if(!delivery_metadata(fd,i,location,&h->roots[i].identity))goto done;
    }
    int root=h->roots[h->count-1].fd;
    if(!(delivery_source(location)?mlv_application_source_tree_open(root,expected->roles[0].edition,h->fds):delivery_staged(location)?mlv_application_staged_tree_open(root,expected->roles[0].edition,h->fds):mlv_application_installed_tree_open(root,expected->roles[0].edition,h->fds)))goto done;
    unsigned part=0;for(unsigned i=0;i<MLV_DELIVERY_NODES;i++){int32_t parent;const char *name;uint64_t maximum;
        if(!mlv_application_delivery_node(expected->roles[0].edition,i,&parent,&name,&maximum)||fstat(h->fds[i],&h->identities[i]))goto done;
        if(maximum){if(part>=MLV_DELIVERY_FILES)goto done;h->files[part]=h->fds[i];h->parts[part].bytes=(uint64_t)h->identities[i].st_size;
            if(!hash_file(h->files[part],h->parts[part].bytes,h->parts[part].sha256))goto done;part++;}
    }
    if(part!=MLV_DELIVERY_FILES)goto done;
    const unsigned exes[]={1,13,MLV_PROVIDER_FILE+1};for(unsigned i=0;i<3;i++)if(h->parts[exes[i]].bytes!=expected->roles[i].bytes||memcmp(h->parts[exes[i]].sha256,expected->roles[i].sha256,32))goto done;
    result=mlv_identity_application_delivery_revalidate(h,output);if(result)goto done;
    if(parts)memcpy(parts,h->parts,MLV_DELIVERY_FILES*sizeof(*parts));*handle=h;return 0;
done:if(mlv_identity_application_delivery_close(h))result=1;memset(output,0,3*sizeof(*output));return result;
}
int32_t mlv_identity_application_source_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3],mlv_identity_build_input parts[MLV_DELIVERY_FILES]){
    if(!parts){if(handle)*handle=NULL;if(output)memset(output,0,3*sizeof(*output));return 1;}return delivery_open(expected,handle,output,parts,NULL,1);
}
int32_t mlv_identity_application_installed_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3]){return delivery_open(expected,handle,output,NULL,NULL,0);}
int32_t mlv_identity_application_staged_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3]){return delivery_open(expected,handle,output,NULL,NULL,2);}
int32_t mlv_identity_application_replacement_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3]){return delivery_open(expected,handle,output,NULL,NULL,5);}

int32_t mlv_identity_release_application_open(const mlv_installed_application_expected *expected,const mlv_release_location *location,void **handle,mlv_identity_observation output[3],mlv_identity_build_input parts[MLV_DELIVERY_FILES]){
    if(!parts||!mlv_release_location_valid(location)){if(handle)*handle=NULL;if(output)memset(output,0,3*sizeof(*output));if(parts)memset(parts,0,MLV_DELIVERY_FILES*sizeof(*parts));return 1;}
    return delivery_open(expected,handle,output,parts,location,(int)location->stage+2);
}

/* A separate Root-only Applications parent, before any application exists.
 * Adding our pending entry may change directory times; authority and exact
 * named ancestors remain fixed. No general writable-parent exception escapes. */
typedef struct {anchor roots[2];size_t count;int broken;} applications_parent;
int32_t mlv_identity_applications_parent_check(void *handle){
    applications_parent *h=handle;struct stat now,named;char path[1024]={0};
    if(!h||h->broken)return 1;
    if(getuid()!=0||geteuid()!=0||h->count!=2)goto refuse;
    for(size_t i=0;i<2;i++)if(!delivery_metadata(h->roots[i].fd,i,0,&now)||!delivery_ancestor(&h->roots[i].identity,&now))goto refuse;
    if(fstatat(h->roots[0].fd,"Applications",&named,AT_SYMLINK_NOFOLLOW)||!delivery_ancestor(&h->roots[1].identity,&named)
        ||fcntl(h->roots[1].fd,F_GETPATH,path)||strnlen(path,sizeof(path))>=sizeof(path)||strcmp(path,"/Applications"))goto refuse;
    return 0;
refuse:h->broken=1;return 1;
}
int32_t mlv_identity_applications_parent_fd(void *handle){applications_parent *h=handle;return mlv_identity_applications_parent_check(h)?-1:h->roots[1].fd;}
int32_t mlv_identity_applications_parent_close(void *handle){
    applications_parent *h=handle;if(!h)return 1;int32_t result=0;while(h->count)if(close(h->roots[--h->count].fd))result=1;free(h);return result;
}
int32_t mlv_identity_applications_parent_open(void **handle){
    if(handle)*handle=NULL;if(!handle||getuid()!=0||geteuid()!=0)return 1;
    applications_parent *h=calloc(1,sizeof(*h));if(!h)return 1;int32_t result=1;
    const int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    for(size_t i=0;i<2;i++){int fd=i?openat(h->roots[0].fd,"Applications",flags):open("/",flags);if(fd<0)goto done;
        h->roots[i].fd=fd;h->count++;if(!delivery_metadata(fd,i,0,&h->roots[i].identity))goto done;}
    result=mlv_identity_applications_parent_check(h);if(result)goto done;*handle=h;return 0;
done:if(mlv_identity_applications_parent_close(h))result=1;return result;
}
int32_t mlv_identity_application_source_read(void *handle,uint32_t part,uint64_t offset,uint8_t *bytes,size_t capacity,size_t *read_bytes){
    if(read_bytes)*read_bytes=0;application_delivery *h=handle;
    if(!h||!delivery_source(h->location)||!bytes||!read_bytes||part>=MLV_DELIVERY_FILES||capacity<1||capacity>65536||offset>h->parts[part].bytes||mlv_identity_application_delivery_check(h))return 1;
    size_t count=(size_t)(h->parts[part].bytes-offset);if(count>capacity)count=capacity;
    if((count&&!exact_read(h->files[part],bytes,count,offset))||mlv_identity_application_delivery_check(h)){h->broken=1;return 1;}
    *read_bytes=count;return 0;
}
/* END RETAINED APPLICATION DELIVERY */

/* BEGIN RETAINED OPERATIONAL EXPECTATIONS: Root filesystem input, not a
 * factory/signer observation, private ACK, consent or OS approval receipt. */
typedef struct {
    anchor roots[5];size_t count;int files[3],broken;struct stat identities[3];uid_t caller;uint32_t purpose;
    char path[256];uint8_t encoded[MLV_APPLICATION_EXPECTED_BYTES];mlv_application_runtime_expected expected;
    size_t marker_length;uint8_t marker[4096];mlv_application_retirement_request retirement;const char *marker_name;
} application_expected_input;
static const char *expected_component(const application_expected_input *h,size_t i){
    const char *names[]={"Library","Application Support","Milvago",h->expected.application.roles[0].edition?"commercial":"community"};return i<4?names[i]:NULL;
}
static int expected_directory(int fd,size_t index,struct stat *s){
    struct stat after;struct statfs fs;
    if(fstat(fd,s)||!S_ISDIR(s->st_mode)||s->st_uid!=0||(s->st_mode&06022)||!deny_only(fd)
        ||fstatfs(fd,&fs)||memcmp(fs.f_fstypename,"apfs",5)||(fs.f_flags&MNT_IGNORE_OWNERSHIP))return 0;
    if(index==4&&(s->st_gid!=0||(s->st_mode&07777)!=0755))return 0;
    return !fstat(fd,&after)&&delivery_same(s,&after);
}
static int expected_leaf(int fd,unsigned index,struct stat *s){
    struct stat after;struct statfs fs;
    if(fstat(fd,s)||!S_ISREG(s->st_mode)||s->st_uid!=0||s->st_gid!=0||s->st_nlink!=1||(s->st_mode&07777)!=0644||s->st_flags
        ||!deny_only(fd)||flistxattr(fd,NULL,0,0)!=0||fstatfs(fd,&fs)||memcmp(fs.f_fstypename,"apfs",5)||(fs.f_flags&MNT_IGNORE_OWNERSHIP))return 0;
    if(index==0?s->st_size!=MLV_APPLICATION_EXPECTED_BYTES:s->st_size<1||s->st_size>(index==2?4096:16384))return 0;
    return !fstat(fd,&after)&&delivery_same(s,&after);
}
int32_t mlv_application_operational_leaf_valid(int32_t fd,uint32_t index){
    struct stat metadata;return index<2&&expected_leaf(fd,index,&metadata);
}
int32_t mlv_application_operational_context_valid(int32_t parent,int32_t runtime,uint32_t edition){
    if(edition>1||getuid()!=0||geteuid()!=0)return 0;
    application_expected_input h={0};h.expected.application.roles[0].edition=edition;
    struct stat now,named,leaf;char path[1024]={0};int result=0;
    const int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    for(size_t i=0;i<5;i++){
        int fd=i?openat(h.roots[i-1].fd,expected_component(&h,i-1),flags):open("/",flags);
        if(fd<0)goto done;h.roots[i].fd=fd;h.count++;
        if(!expected_directory(fd,i,&h.roots[i].identity))goto done;
    }
    if(!expected_directory(parent,4,&now)||!delivery_ancestor(&now,&h.roots[4].identity)
        ||fcntl(parent,F_GETPATH,path)||strnlen(path,sizeof(path))>=sizeof(path))goto done;
    int n=snprintf(h.path,sizeof(h.path),"/Library/Application Support/Milvago/%s",edition?"commercial":"community");
    if(n<1||n>=(int)sizeof(h.path)||strcmp(path,h.path)||!expected_leaf(runtime,1,&leaf)
        ||fstatat(parent,"runtime.json",&named,AT_SYMLINK_NOFOLLOW)||!delivery_same(&leaf,&named))goto done;
    for(size_t i=0;i<5;i++)if(!expected_directory(h.roots[i].fd,i,&now)||!delivery_ancestor(&now,&h.roots[i].identity)
        ||(i&&(fstatat(h.roots[i-1].fd,expected_component(&h,i-1),&named,AT_SYMLINK_NOFOLLOW)||!delivery_ancestor(&now,&named))))goto done;
    if(!expected_directory(parent,4,&now)||!delivery_ancestor(&now,&h.roots[4].identity)
        ||!expected_leaf(runtime,1,&now)||!delivery_same(&leaf,&now)
        ||fstatat(parent,"runtime.json",&named,AT_SYMLINK_NOFOLLOW)||!delivery_same(&now,&named))goto done;
    result=1;
done:while(h.count)if(close(h.roots[--h.count].fd))result=0;return result;
}
/* Purpose tags never cross-convert. An ordinary activation expectation can
 * only check absence; the retirement handle retains and authenticates presence. */
static int application_not_retiring(int parent);
/* Selection is retained as well as the FD. Pending is ambiguous and a new
 * priority marker invalidates a previously selected legacy context. */
static const char *application_retirement_marker_name(int parent){
    struct stat metadata;
    if(fstatat(parent,".provider-retirement.pending",&metadata,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)return NULL;
    if(fstatat(parent,"provider-retirement.json",&metadata,AT_SYMLINK_NOFOLLOW)==0)return "provider-retirement.json";
    return errno==ENOENT?"service-retirement.json":NULL;
}
static int application_retirement_current(application_expected_input *h){
    struct stat now,named;uint8_t bytes[4096],extra;mlv_application_retirement_request parsed;
    char boot_text[37]={0};size_t boot_length=sizeof(boot_text);uuid_t boot;
    const char *selected=application_retirement_marker_name(h->roots[4].fd);
    if(!h->marker_name||!selected||strcmp(selected,h->marker_name))return 0;
    if(h->purpose!=2||h->marker_length<1||h->marker_length>sizeof(bytes)
        ||!expected_leaf(h->files[2],2,&now)||!delivery_same(&now,&h->identities[2])
        ||fstatat(h->roots[4].fd,h->marker_name,&named,AT_SYMLINK_NOFOLLOW)||!delivery_same(&now,&named)
        ||!exact_read(h->files[2],bytes,h->marker_length,0)||memcmp(bytes,h->marker,h->marker_length)
        ||pread(h->files[2],&extra,1,h->marker_length)!=0
        ||!mlv_application_retirement_decode(bytes,h->marker_length,&parsed)
        ||memcmp(&parsed,&h->retirement,sizeof(parsed))
        ||parsed.edition!=h->expected.application.roles[0].edition
        ||memcmp(parsed.release_commitment,h->expected.release_commitment,32)
        ||sysctlbyname("kern.bootsessionuuid",boot_text,&boot_length,NULL,0)||boot_length!=sizeof(boot_text)||boot_text[36]
        ||uuid_parse(boot_text,boot)||memcmp(boot,parsed.boot,16))return 0;
    selected=application_retirement_marker_name(h->roots[4].fd);
    return selected&&!strcmp(selected,h->marker_name)&&expected_leaf(h->files[2],2,&now)&&delivery_same(&now,&h->identities[2])
        &&!fstatat(h->roots[4].fd,h->marker_name,&named,AT_SYMLINK_NOFOLLOW)&&delivery_same(&now,&named);
}
static int32_t application_context_check(void *handle,uint32_t purpose){
    application_expected_input *h=handle;struct stat now,named;char path[1024]={0};uint8_t bytes[MLV_APPLICATION_EXPECTED_BYTES],hash[32],extra;
    if(!h||h->broken)return 1;
    if((purpose!=1&&purpose!=2)||h->purpose!=purpose||h->count!=5||getuid()!=h->caller||geteuid()!=h->caller)goto refuse;
    for(size_t i=0;i<5;i++){
        if(!expected_directory(h->roots[i].fd,i,&now)||!delivery_ancestor(&h->roots[i].identity,&now))goto refuse;
        if(i&&(fstatat(h->roots[i-1].fd,expected_component(h,i-1),&named,AT_SYMLINK_NOFOLLOW)||!delivery_ancestor(&now,&named)))goto refuse;
    }
    int parent=h->roots[4].fd;
    if(fcntl(parent,F_GETPATH,path)||strnlen(path,sizeof(path))>=sizeof(path)||strcmp(path,h->path))goto refuse;
    if(purpose==1?!application_not_retiring(parent):!application_retirement_current(h))goto refuse;
    const char *names[]={"application-runtime.expected","runtime.json"};
    for(unsigned i=0;i<2;i++)if(!expected_leaf(h->files[i],i,&now)||!delivery_same(&h->identities[i],&now)
        ||fstatat(parent,names[i],&named,AT_SYMLINK_NOFOLLOW)||!delivery_same(&now,&named))goto refuse;
    if(!exact_read(h->files[0],bytes,sizeof(bytes),0)||memcmp(bytes,h->encoded,sizeof(bytes))
        ||pread(h->files[0],&extra,1,sizeof(bytes))!=0||!hash_file(h->files[1],(uint64_t)h->identities[1].st_size,hash)
        ||memcmp(hash,h->expected.runtime_sha256,32))goto refuse;
    for(unsigned i=0;i<2;i++)if(!expected_leaf(h->files[i],i,&now)||!delivery_same(&h->identities[i],&now)
        ||fstatat(parent,names[i],&named,AT_SYMLINK_NOFOLLOW)||!delivery_same(&now,&named))goto refuse;
    for(size_t i=0;i<5;i++)if(!expected_directory(h->roots[i].fd,i,&now)||!delivery_ancestor(&h->roots[i].identity,&now)
        ||(i&&(fstatat(h->roots[i-1].fd,expected_component(h,i-1),&named,AT_SYMLINK_NOFOLLOW)||!delivery_ancestor(&now,&named))))goto refuse;
    if(purpose==1?!application_not_retiring(parent):!application_retirement_current(h))goto refuse;
    return 0;
refuse:h->broken=1;return 1;
}
static int application_not_retiring(int parent){
    return mlv_application_activation_markers_absent(parent);
}
int32_t mlv_identity_application_expected_check(void *handle){return application_context_check(handle,1);}
int32_t mlv_identity_application_retirement_check(void *handle){return application_context_check(handle,2);}
int32_t mlv_identity_application_expected_close(void *handle){
    application_expected_input *h=handle;if(!h)return 1;int32_t result=0;
    for(int i=2;i>=0;i--){int fd=h->files[i];h->files[i]=-1;if(fd>=0&&close(fd))result=1;}
    while(h->count)if(close(h->roots[--h->count].fd))result=1;free(h);return result;
}
int32_t mlv_identity_application_retirement_close(void *handle){return mlv_identity_application_expected_close(handle);}
static int32_t application_context_open(uint32_t edition,const char *team,const char *release,uint32_t cpu,uint32_t purpose,void **handle,mlv_application_runtime_expected *output){
    if(handle)*handle=NULL;if(output)memset(output,0,sizeof(*output));
    if(!handle||!output||edition>1||!team||!release||strnlen(team,11)!=10||strnlen(release,24)>=24
        ||(purpose!=1&&purpose!=2)||(cpu!=ARM_CPU&&cpu!=INTEL_CPU)||getuid()!=geteuid()||getuid()==(uid_t)-1)return 1;
    application_expected_input *h=calloc(1,sizeof(*h));if(!h)return 1;for(size_t i=0;i<3;i++)h->files[i]=-1;
    h->purpose=purpose;h->caller=getuid();h->expected.application.roles[0].edition=edition;int32_t result=1;
    int n=snprintf(h->path,sizeof(h->path),"/Library/Application Support/Milvago/%s",edition?"commercial":"community");if(n<1||n>=(int)sizeof(h->path))goto done;
    const int flags=O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    for(size_t i=0;i<5;i++){int fd=i?openat(h->roots[i-1].fd,expected_component(h,i-1),flags|O_DIRECTORY):open("/",flags|O_DIRECTORY);
        if(fd<0)goto done;h->roots[i].fd=fd;h->count++;if(!expected_directory(fd,i,&h->roots[i].identity))goto done;}
    const char *names[]={"application-runtime.expected","runtime.json"};
    for(unsigned i=0;i<2;i++){h->files[i]=openat(h->roots[4].fd,names[i],flags);if(h->files[i]<0||!expected_leaf(h->files[i],i,&h->identities[i]))goto done;}
    if(!exact_read(h->files[0],h->encoded,sizeof(h->encoded),0)||!mlv_application_expected_decode(h->encoded,sizeof(h->encoded),&h->expected))goto done;
    if(purpose==2){
        h->marker_name=application_retirement_marker_name(h->roots[4].fd);if(!h->marker_name)goto done;
        h->files[2]=openat(h->roots[4].fd,h->marker_name,flags);
        if(h->files[2]<0||!expected_leaf(h->files[2],2,&h->identities[2]))goto done;
        h->marker_length=(size_t)h->identities[2].st_size;
        if(!exact_read(h->files[2],h->marker,h->marker_length,0)||!mlv_application_retirement_decode(h->marker,h->marker_length,&h->retirement))goto done;
    }
    const mlv_identity_expected *app=&h->expected.application.roles[0];
    if(app->edition!=edition||app->cpus[0]!=cpu||strcmp(app->team,team)||strcmp(app->release,release)||application_context_check(h,purpose))goto done;
    *output=h->expected;*handle=h;return 0;
done:if(mlv_identity_application_expected_close(h))result=1;memset(output,0,sizeof(*output));return result;
}
int32_t mlv_identity_application_expected_open(uint32_t edition,const char *team,const char *release,uint32_t cpu,void **handle,mlv_application_runtime_expected *output){return application_context_open(edition,team,release,cpu,1,handle,output);}
int32_t mlv_identity_application_retirement_open(uint32_t edition,const char *team,const char *release,uint32_t cpu,void **handle,mlv_application_runtime_expected *output){return application_context_open(edition,team,release,cpu,2,handle,output);}
/* END RETAINED OPERATIONAL EXPECTATIONS */

int32_t mlv_identity_inspect_application_bundle(const char *path,const mlv_application_expected *expected,mlv_identity_observation output[3]){
    if(!output)return 1;memset(output,0,3*sizeof(*output));
    if(!path||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1||!application_expected(expected))return 1;
    anchor roots[33];size_t count=0;memset(roots,0,sizeof(roots));
    int app[25],safari[MLV_SAFARI_NODES],provider[17],flat[MLV_APPLICATION_NODES],files[MLV_APPLICATION_FILES];
    for(unsigned i=0;i<25;i++)app[i]=-1;for(unsigned i=0;i<MLV_SAFARI_NODES;i++)safari[i]=-1;for(unsigned i=0;i<17;i++)provider[i]=-1;
    struct stat identities[MLV_APPLICATION_NODES];mlv_identity_build_input captures[MLV_APPLICATION_FILES];uint8_t before[MLV_APPLICATION_FILES][32],again[32];
    int32_t result=1;
    const char *name=expected->application.edition?"Milvago Enterprise.app":"Milvago Community.app";
    if(!open_bundle_root_named(path,name,roots,&count)||!mlv_application_tree_open(roots[count-1].fd,expected->application.edition,app,safari,provider))goto done;
    unsigned position=0;
    for(unsigned tree=0;tree<3;tree++)for(unsigned i=0;i<(tree==0?25:tree==1?MLV_SAFARI_NODES:17);i++){
        flat[position]=tree==0?app[i]:tree==1?safari[i]:provider[i];if(fstat(flat[position],&identities[position]))goto done;position++;
    }
    captures[0]=expected->info;captures[1].bytes=expected->application.bytes;memcpy(captures[1].sha256,expected->application.sha256,32);
    captures[2]=expected->profile;captures[3]=expected->seal;for(unsigned i=0;i<8;i++)captures[4+i]=expected->locales[i];
    captures[12]=expected->safari.info;captures[13].bytes=expected->safari.safari.bytes;memcpy(captures[13].sha256,expected->safari.safari.sha256,32);
    for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++)captures[14+i]=expected->safari.resources[i];captures[MLV_PROVIDER_FILE-1]=expected->safari.seal;
    captures[MLV_PROVIDER_FILE]=expected->provider.info;captures[MLV_PROVIDER_FILE+1].bytes=expected->provider.provider.bytes;memcpy(captures[MLV_PROVIDER_FILE+1].sha256,expected->provider.provider.sha256,32);
    captures[MLV_PROVIDER_FILE+2]=expected->provider.pins;for(unsigned i=0;i<4;i++)captures[MLV_PROVIDER_FILE+3+i]=expected->provider.locales[i];captures[MLV_PROVIDER_FILE+7]=expected->provider.profile;captures[MLV_PROVIDER_FILE+8]=expected->provider.seal;
    for(unsigned i=0;i<12;i++)files[i]=app[11+i];for(unsigned i=0;i<MLV_SAFARI_FILES;i++)files[12+i]=safari[4+i];for(unsigned i=0;i<9;i++)files[MLV_PROVIDER_FILE+i]=provider[8+i];
    for(unsigned i=0;i<MLV_APPLICATION_FILES;i++){struct stat file;
        if(fstat(files[i],&file)||(uint64_t)file.st_size!=captures[i].bytes||!hash_file(files[i],captures[i].bytes,before[i])||memcmp(before[i],captures[i].sha256,32))goto done;
    }
    if(!application_stable(roots[count-1].fd,expected->application.edition,app,safari,provider,flat,identities)||!stable(roots,count,path))goto done;
    result=application_held_payload(path,app,safari,provider,expected,output);if(result)goto done;
    result=1;for(unsigned i=0;i<MLV_APPLICATION_FILES;i++)if(!hash_file(files[i],captures[i].bytes,again)||memcmp(before[i],again,32))goto done;
    if(!application_stable(roots[count-1].fd,expected->application.edition,app,safari,provider,flat,identities)||!stable(roots,count,path))goto done;
    result=0;
done:
    if(!mlv_application_tree_close(app,safari,provider))result=1;while(count)if(close(roots[--count].fd))result=1;
    if(result)memset(output,0,3*sizeof(*output));return result;
}

static void application_payload_files(const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17],int files[MLV_APPLICATION_PAYLOADS]){
    for(unsigned i=0;i<3;i++)files[i]=app[11+i];for(unsigned i=0;i<8;i++)files[3+i]=app[15+i];
    for(unsigned i=0;i<MLV_SAFARI_PAYLOADS;i++)files[11+i]=safari[4+i];for(unsigned i=0;i<8;i++)files[MLV_PROVIDER_PAYLOAD+i]=provider[8+i];
}
int32_t mlv_identity_inspect_application_build(const char *input_path,const char *signed_path,const mlv_application_expected *expected,const mlv_application_unsigned *input,mlv_identity_observation output[3]){
    if(!output)return 1;memset(output,0,3*sizeof(*output));
    mlv_identity_build_input captures[2][MLV_APPLICATION_PAYLOADS];
    if(!input_path||!signed_path||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1||!application_expected(expected)||!mlv_application_build_captures(input,expected,captures))return 1;
    anchor roots[2][33];size_t counts[2]={0,0};memset(roots,0,sizeof(roots));
    int app[2][25],safari[2][MLV_SAFARI_NODES],provider[2][17],flat[2][MLV_APPLICATION_NODES],files[2][MLV_APPLICATION_PAYLOADS];
    for(unsigned tree=0;tree<2;tree++){for(unsigned i=0;i<25;i++)app[tree][i]=-1;for(unsigned i=0;i<MLV_SAFARI_NODES;i++)safari[tree][i]=-1;for(unsigned i=0;i<17;i++)provider[tree][i]=-1;for(unsigned i=0;i<MLV_APPLICATION_NODES;i++)flat[tree][i]=-1;}
    struct stat identities[2][MLV_APPLICATION_NODES];memset(identities,0,sizeof(identities));uint8_t before[2][MLV_APPLICATION_PAYLOADS][32],seals_before[3][32],again[32];int32_t result=1;
    const char *paths[]={input_path,signed_path},*name=expected->application.edition?"Milvago Enterprise.app":"Milvago Community.app";
    for(unsigned tree=0;tree<2;tree++){
        if(!open_bundle_root_named(paths[tree],name,roots[tree],&counts[tree]))goto done;
        int root=roots[tree][counts[tree]-1].fd;
        if(!(tree?mlv_application_tree_open(root,expected->application.edition,app[tree],safari[tree],provider[tree]):mlv_application_unsigned_tree_open(root,expected->application.edition,app[tree],safari[tree],provider[tree])))goto done;
        unsigned position=0;
        for(unsigned kind=0;kind<3;kind++)for(unsigned i=0;i<(kind==0?25:kind==1?MLV_SAFARI_NODES:17);i++){
            flat[tree][position]=kind==0?app[tree][i]:kind==1?safari[tree][i]:provider[tree][i];
            if(flat[tree][position]>=0&&fstat(flat[tree][position],&identities[tree][position]))goto done;position++;
        }
        application_payload_files(app[tree],safari[tree],provider[tree],files[tree]);
    }
    // Include roots and directories, not only the payloads, in cross-capture alias refusal.
    for(int i=-1;i<MLV_APPLICATION_NODES;i++){
        if(i>=0&&flat[0][i]<0)continue;const struct stat *a=i<0?&roots[0][counts[0]-1].identity:&identities[0][i];
        for(int j=-1;j<MLV_APPLICATION_NODES;j++){const struct stat *b=j<0?&roots[1][counts[1]-1].identity:&identities[1][j];if(a->st_dev==b->st_dev&&a->st_ino==b->st_ino)goto done;}
    }
    const int seals[]={app[1][14],safari[1][MLV_SAFARI_SEAL_NODE],provider[1][16]};
    const mlv_identity_build_input *seal_captures[]={&expected->seal,&expected->safari.seal,&expected->provider.seal};
    for(unsigned phase=0;phase<2;phase++){
        result=1;
        for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<MLV_APPLICATION_PAYLOADS;i++){
            struct stat file;if(fstat(files[tree][i],&file)||(uint64_t)file.st_size!=captures[tree][i].bytes||!hash_file(files[tree][i],captures[tree][i].bytes,again))goto done;
            if(!phase){if(memcmp(again,captures[tree][i].sha256,32))goto done;memcpy(before[tree][i],again,32);}else if(memcmp(again,before[tree][i],32))goto done;
        }
        for(unsigned i=0;i<3;i++){
            struct stat file;if(fstat(seals[i],&file)||(uint64_t)file.st_size!=seal_captures[i]->bytes||!hash_file(seals[i],seal_captures[i]->bytes,again))goto done;
            if(!phase){if(memcmp(again,seal_captures[i]->sha256,32))goto done;memcpy(seals_before[i],again,32);}else if(memcmp(again,seals_before[i],32))goto done;
        }
        for(unsigned tree=0;tree<2;tree++)if(!application_stable_mode(roots[tree][counts[tree]-1].fd,expected->application.edition,app[tree],safari[tree],provider[tree],flat[tree],identities[tree],(int)tree)||!stable(roots[tree],counts[tree],paths[tree]))goto done;
        if(!phase){
            if(!mlv_application_bundle_delta(files[0],files[1],input,expected))goto done;
            result=application_held_payload(signed_path,app[1],safari[1],provider[1],expected,output);if(result)goto done;
        }
    }
    result=0;
done:
    for(unsigned tree=0;tree<2;tree++){if(!mlv_application_tree_close(app[tree],safari[tree],provider[tree]))result=1;while(counts[tree])if(close(roots[tree][--counts[tree]].fd))result=1;}
    if(result)memset(output,0,3*sizeof(*output));return result;
}

int32_t mlv_identity_inspect_safari_build(const char *input_path,const char *signed_path,const mlv_safari_expected *expected,const mlv_safari_unsigned *input,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(!input_path||!signed_path||!input||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1||!safari_expected(expected)
        ||expected->safari.count!=1||input->executable.bytes<64||input->executable.bytes>=expected->safari.bytes||!nonzero(input->executable.sha256,32))return 1;
    const mlv_identity_build_input *inparts[MLV_SAFARI_PAYLOADS],*outparts[MLV_SAFARI_FILES];inparts[0]=&input->info;inparts[1]=&input->executable;outparts[0]=&expected->info;outparts[1]=NULL;
    for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++){inparts[i+2]=&input->resources[i];outparts[i+2]=&expected->resources[i];}outparts[MLV_SAFARI_PAYLOADS]=&expected->seal;
    for(unsigned i=0;i<MLV_SAFARI_PAYLOADS;i++)if(i!=1&&(inparts[i]->bytes!=outparts[i]->bytes||memcmp(inparts[i]->sha256,outparts[i]->sha256,32)))return 1;
    anchor roots[2][33];size_t counts[2]={0,0};memset(roots,0,sizeof(roots));
    int fds[2][MLV_SAFARI_NODES];for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<MLV_SAFARI_NODES;i++)fds[tree][i]=-1;
    struct stat identities[2][MLV_SAFARI_NODES];memset(identities,0,sizeof(identities));uint8_t before[2][MLV_SAFARI_FILES][32],again[32];int32_t result=1;
    if(!open_bundle_root_named(input_path,"Milvago Safari.appex",roots[0],&counts[0])||!open_bundle_root_named(signed_path,"Milvago Safari.appex",roots[1],&counts[1]))goto done;
    int in_root=roots[0][counts[0]-1].fd,out_root=roots[1][counts[1]-1].fd;
    if(!mlv_safari_unsigned_tree_open(in_root,fds[0])||!mlv_safari_tree_open(out_root,fds[1]))goto done;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<MLV_SAFARI_NODES;i++){
        if(!tree&&(i==3||i==MLV_SAFARI_SEAL_NODE))continue;
        if(fstat(fds[tree][i],&identities[tree][i])||identities[tree][i].st_dev!=roots[tree][counts[tree]-1].identity.st_dev)goto done;
    }
    for(int i=-1;i<MLV_SAFARI_NODES;i++){
        if(i==3||i==MLV_SAFARI_SEAL_NODE)continue;
        const struct stat *a=i<0?&roots[0][counts[0]-1].identity:&identities[0][i];
        for(int j=-1;j<MLV_SAFARI_NODES;j++){
            const struct stat *b=j<0?&roots[1][counts[1]-1].identity:&identities[1][j];
            if(a->st_dev==b->st_dev&&a->st_ino==b->st_ino)goto done;
        }
    }
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<(tree?MLV_SAFARI_FILES:MLV_SAFARI_PAYLOADS);i++){
        uint64_t size=tree?(i==1?expected->safari.bytes:outparts[i]->bytes):inparts[i]->bytes;
        const uint8_t *hash=tree?(i==1?expected->safari.sha256:outparts[i]->sha256):inparts[i]->sha256;
        if((uint64_t)identities[tree][i+4].st_size!=size||!hash_file(fds[tree][i+4],size,before[tree][i])||memcmp(before[tree][i],hash,32))goto done;
    }
    if(!safari_stable_mode(in_root,fds[0],identities[0],0)||!safari_stable(out_root,fds[1],identities[1])
        ||!stable(roots[0],counts[0],input_path)||!stable(roots[1],counts[1],signed_path))goto done;
    if(!mlv_safari_bundle_delta(&fds[0][4],&fds[1][4],input,expected))goto done;
    result=mlv_identity_inspect_safari_bundle(signed_path,expected,output);if(result)goto done;
    result=1;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<(tree?MLV_SAFARI_FILES:MLV_SAFARI_PAYLOADS);i++){
        uint64_t size=tree?(i==1?expected->safari.bytes:outparts[i]->bytes):inparts[i]->bytes;
        if(!hash_file(fds[tree][i+4],size,again)||memcmp(before[tree][i],again,32))goto done;
    }
    if(!safari_stable_mode(in_root,fds[0],identities[0],0)||!safari_stable(out_root,fds[1],identities[1])
        ||!stable(roots[0],counts[0],input_path)||!stable(roots[1],counts[1],signed_path))goto done;
    result=0;
done:
    for(unsigned tree=0;tree<2;tree++){if(!mlv_safari_tree_close(fds[tree]))result=1;while(counts[tree])if(close(roots[tree][--counts[tree]].fd))result=1;}
    if(result)memset(output,0,sizeof(*output));return result;
}
int32_t mlv_identity_inspect_provider_bundle(const char *path,const mlv_provider_expected *expected,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(!path||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1||!provider_expected(expected))return 1;
    char name[96];int n=snprintf(name,sizeof(name),"ai.milvago.%s.network-proxy.systemextension",expected->provider.edition?"commercial":"community");if(n<1||n>=(int)sizeof(name))return 1;
    anchor roots[33];size_t count=0;memset(roots,0,sizeof(roots));int fds[17];for(unsigned i=0;i<17;i++)fds[i]=-1;
    struct stat identities[17];uint8_t before[9][32],again[32];int32_t result=1;
    if(!open_bundle_root_named(path,name,roots,&count)||!mlv_provider_tree_open(roots[count-1].fd,fds))goto done;
    for(unsigned i=0;i<17;i++)if(fstat(fds[i],&identities[i]))goto done;
    const uint64_t sizes[]={expected->info.bytes,expected->provider.bytes,expected->pins.bytes,expected->locales[0].bytes,expected->locales[1].bytes,expected->locales[2].bytes,expected->locales[3].bytes,expected->profile.bytes,expected->seal.bytes};
    const uint8_t *hashes[]={expected->info.sha256,expected->provider.sha256,expected->pins.sha256,expected->locales[0].sha256,expected->locales[1].sha256,expected->locales[2].sha256,expected->locales[3].sha256,expected->profile.sha256,expected->seal.sha256};
    for(unsigned i=0;i<9;i++)if((uint64_t)identities[i+8].st_size!=sizes[i]||!hash_file(fds[i+8],sizes[i],before[i])||memcmp(before[i],hashes[i],32))goto done;
    if(!provider_tree_stable(roots[count-1].fd,fds,identities)||!stable(roots,count,path))goto done;
    result=provider_held_payload(path,fds,expected,output);if(result)goto done;
    result=1;
    for(unsigned i=0;i<9;i++)if(!hash_file(fds[i+8],sizes[i],again)||memcmp(before[i],again,32))goto done;
    if(!provider_tree_stable(roots[count-1].fd,fds,identities)||!stable(roots,count,path))goto done;
    result=0;
done:
    if(!mlv_provider_tree_close(fds))result=1;
    while(count)if(close(roots[--count].fd))result=1;
    if(result)memset(output,0,sizeof(*output));return result;
}

int32_t mlv_identity_inspect_provider_build(const char *input_path,const char *signed_path,const mlv_provider_expected *expected,const mlv_provider_unsigned *input,mlv_identity_observation *output){
    if(!output)return 1;memset(output,0,sizeof(*output));
    if(!input_path||!signed_path||!input||geteuid()==0||getuid()!=geteuid()||getuid()==(uid_t)-1
        ||!provider_expected(expected)||expected->provider.count!=1||input->executable.bytes<64
        ||input->executable.bytes>=expected->provider.bytes||!nonzero(input->executable.sha256,32))return 1;
    const mlv_identity_build_input *inparts[]={&input->info,&input->executable,&input->pins,&input->locales[0],&input->locales[1],&input->locales[2],&input->locales[3],&input->profile};
    const mlv_identity_build_input *outparts[]={&expected->info,NULL,&expected->pins,&expected->locales[0],&expected->locales[1],&expected->locales[2],&expected->locales[3],&expected->profile,&expected->seal};
    for(unsigned i=0;i<8;i++)if(i!=1&&(inparts[i]->bytes!=outparts[i]->bytes||memcmp(inparts[i]->sha256,outparts[i]->sha256,32)))return 1;
    char name[96];int n=snprintf(name,sizeof(name),"ai.milvago.%s.network-proxy.systemextension",expected->provider.edition?"commercial":"community");if(n<1||n>=(int)sizeof(name))return 1;
    anchor roots[2][33];size_t counts[2]={0,0};memset(roots,0,sizeof(roots));
    int fds[2][17];for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<17;i++)fds[tree][i]=-1;
    struct stat identities[2][17];memset(identities,0,sizeof(identities));uint8_t before[2][9][32],again[32];int32_t result=1;
    if(!open_bundle_root_named(input_path,name,roots[0],&counts[0])||!open_bundle_root_named(signed_path,name,roots[1],&counts[1]))goto done;
    int in_root=roots[0][counts[0]-1].fd,out_root=roots[1][counts[1]-1].fd;
    if(roots[0][counts[0]-1].identity.st_dev==roots[1][counts[1]-1].identity.st_dev
        &&roots[0][counts[0]-1].identity.st_ino==roots[1][counts[1]-1].identity.st_ino)goto done;
    if(!mlv_provider_unsigned_tree_open(in_root,fds[0])||!mlv_provider_tree_open(out_root,fds[1]))goto done;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<17;i++){
        if(!tree&&(i==3||i==16))continue;
        if(fstat(fds[tree][i],&identities[tree][i])||identities[tree][i].st_dev!=roots[tree][counts[tree]-1].identity.st_dev)goto done;
    }
    for(unsigned i=8;i<16;i++)for(unsigned j=8;j<17;j++)
        if(identities[0][i].st_dev==identities[1][j].st_dev&&identities[0][i].st_ino==identities[1][j].st_ino)goto done;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<(tree?9:8);i++){
        uint64_t size=tree?(i==1?expected->provider.bytes:outparts[i]->bytes):inparts[i]->bytes;
        const uint8_t *hash=tree?(i==1?expected->provider.sha256:outparts[i]->sha256):inparts[i]->sha256;
        if((uint64_t)identities[tree][i+8].st_size!=size||!hash_file(fds[tree][i+8],size,before[tree][i])||memcmp(before[tree][i],hash,32))goto done;
    }
    if(!provider_tree_stable_mode(in_root,fds[0],identities[0],0)||!provider_tree_stable(out_root,fds[1],identities[1])
        ||!stable(roots[0],counts[0],input_path)||!stable(roots[1],counts[1],signed_path))goto done;
    if(!mlv_provider_bundle_delta(&fds[0][8],&fds[1][8],input,expected))goto done;
    result=mlv_identity_inspect_provider_bundle(signed_path,expected,output);if(result)goto done;
    result=1;
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<(tree?9:8);i++){
        uint64_t size=tree?(i==1?expected->provider.bytes:outparts[i]->bytes):inparts[i]->bytes;
        if(!hash_file(fds[tree][i+8],size,again)||memcmp(before[tree][i],again,32))goto done;
    }
    if(!provider_tree_stable_mode(in_root,fds[0],identities[0],0)||!provider_tree_stable(out_root,fds[1],identities[1])
        ||!stable(roots[0],counts[0],input_path)||!stable(roots[1],counts[1],signed_path))goto done;
    result=0;
done:
    for(unsigned tree=0;tree<2;tree++){
        if(!mlv_provider_tree_close(fds[tree]))result=1;
        while(counts[tree])if(close(roots[tree][--counts[tree]].fd))result=1;
    }
    if(result)memset(output,0,sizeof(*output));return result;
}
