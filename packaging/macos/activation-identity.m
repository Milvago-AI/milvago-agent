#import "activation-identity.h"
#import "activation-state.h"
#import <Security/Security.h>
#import <SystemExtensions/SystemExtensions.h>
#include "application.h"
#include "safari.h"
#include "identity.h"
#include <mach-o/dyld.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <libproc.h>
#include <unistd.h>
#include <string.h>

#ifndef MILVAGO_ACTIVATION_TEAM
#define MILVAGO_ACTIVATION_TEAM ""
#define MILVAGO_ACTIVATION_RELEASE ""
#define MILVAGO_ACTIVATION_EDITION ""
#endif

static BOOL same(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode
        && a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_flags == b->st_flags
        && a->st_nlink == b->st_nlink && a->st_size == b->st_size
        && a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec
        && a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
}
static BOOL closeOwned(int *owner) {
    int fd = *owner; *owner = -1;
    if (fd < 0 || close(fd) == 0) return YES;
    mlv_application_invalidate(); return NO;
}
static BOOL directory(int fd, struct stat *identity) {
    struct stat after; struct statfs fs;
    return fstat(fd, identity) == 0 && S_ISDIR(identity->st_mode) && identity->st_uid == 0
        && !(identity->st_mode & 06022) && fstatfs(fd, &fs) == 0 && !memcmp(fs.f_fstypename, "apfs", 5)
        && !(fs.f_flags & MNT_IGNORE_OWNERSHIP) && mlv_safari_acl_deny_only(fd)
        && fstat(fd, &after) == 0 && same(identity, &after);
}
static NSDictionary *entitlements(NSString *team, NSString *edition, unsigned role) {
    if (role == 0) return @{@"com.apple.security.app-sandbox": @YES,
        @"com.apple.application-identifier": [NSString stringWithFormat:@"%@.ai.milvago.%@", team, edition],
        @"com.apple.security.application-groups": @[[NSString stringWithFormat:@"%@.ai.milvago.%@", team, edition]],
        @"com.apple.developer.team-identifier": team,
        @"com.apple.developer.system-extension.install": @YES,
        @"com.apple.developer.networking.networkextension": @[@"app-proxy-provider-systemextension"]};
    NSString *group = [NSString stringWithFormat:@"%@.ai.milvago.%@%@", team, edition, role == 1 ? @".browser" : @""];
    if (role == 1) return @{@"com.apple.security.app-sandbox": @YES, @"com.apple.security.application-groups": @[group]};
    return @{@"com.apple.security.app-sandbox": @YES, @"com.apple.security.network.client": @YES,
        @"com.apple.application-identifier": [NSString stringWithFormat:@"%@.ai.milvago.%@.network-proxy", team, edition],
        @"com.apple.developer.team-identifier": team,
        @"com.apple.security.application-groups": @[group],
        @"com.apple.developer.networking.networkextension": @[@"app-proxy-provider-systemextension"]};
}
static BOOL grants(CFDictionaryRef info, NSDictionary *expected) {
    CFTypeRef raw = CFDictionaryGetValue(info, kSecCodeInfoEntitlementsDict);
    if (!raw || CFGetTypeID(raw) != CFDictionaryGetTypeID() || CFDictionaryGetCount(raw) != (CFIndex)expected.count) return NO;
    NSDictionary *actual = (__bridge NSDictionary *)raw;
    for (NSString *key in expected) {
        id value = actual[key], wanted = expected[key];
        if (!value || ![value isEqual:wanted]) return NO;
        if (CFGetTypeID((__bridge CFTypeRef)wanted) == CFBooleanGetTypeID()
            && CFGetTypeID((__bridge CFTypeRef)value) != CFBooleanGetTypeID()) return NO;
    }
    return YES;
}
static NSData *codeInfo(SecStaticCodeRef code, NSString *path, NSString *identifier, NSString *release,
    NSDictionary *expected) {
    CFDictionaryRef info = NULL; NSData *result = nil;
    if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) != errSecSuccess || !info) return nil;
    @try {
        CFTypeRef executable = CFDictionaryGetValue(info, kSecCodeInfoMainExecutable);
        CFTypeRef plist = CFDictionaryGetValue(info, kSecCodeInfoPList), unique = CFDictionaryGetValue(info, kSecCodeInfoUnique);
        CFTypeRef name = CFDictionaryGetValue(info, kSecCodeInfoIdentifier), flags = CFDictionaryGetValue(info, kSecCodeInfoFlags);
        uint32_t bits = 0;
        if (!executable || CFGetTypeID(executable) != CFURLGetTypeID() || ![((__bridge NSURL *)executable).path isEqual:path]
            || !name || CFGetTypeID(name) != CFStringGetTypeID() || ![(__bridge NSString *)name isEqual:identifier]
            || !plist || CFGetTypeID(plist) != CFDictionaryGetTypeID()
            || !unique || CFGetTypeID(unique) != CFDataGetTypeID() || CFDataGetLength(unique) != 20
            || !flags || CFGetTypeID(flags) != CFNumberGetTypeID() || !CFNumberGetValue(flags, kCFNumberSInt32Type, &bits)
            || (bits & 0x12000) != 0x12000 || (bits & 2) || !grants(info, expected)) return nil;
        NSDictionary *metadata = (__bridge NSDictionary *)plist;
        if (![metadata[@"CFBundleIdentifier"] isEqual:identifier] || ![metadata[@"CFBundleVersion"] isEqual:release]
            || ![metadata[@"CFBundleShortVersionString"] isEqual:release]) return nil;
        result = [(__bridge NSData *)unique copy];
    } @finally { CFRelease(info); }
    return result;
}

@interface MLVActivationIdentity ()
+ (nullable instancetype)openForRetirement:(BOOL)retirement check:(MLVActivationCheck *)check;
- (BOOL)checkContext;
@end

@implementation MLVActivationIdentity {
    mlv_application_anchor *_anchor;
    NSString *_team, *_edition, *_release, *_appIdentifier, *_appPath, *_providerIdentifier, *_providerPath;
    NSData *_providerHash;
    SecRequirementRef _appRequirement;
    SecCodeRef _running;
    void *_expectedInput, *_installed;
    mlv_application_runtime_expected _expected;
    BOOL _broken, _retirement;
}
- (NSString *)providerIdentifier { return _providerIdentifier; }
- (void)dealloc {
    if (_installed && mlv_identity_application_delivery_close(_installed) != 0) mlv_application_invalidate();
    if (_expectedInput && mlv_identity_application_expected_close(_expectedInput) != 0) mlv_application_invalidate();
    mlv_application_close(_anchor);
    if (_running) CFRelease(_running);
    if (_appRequirement) CFRelease(_appRequirement);
}
- (SecRequirementRef)requirement:(NSString *)identifier CF_RETURNS_RETAINED {
    NSString *text = [NSString stringWithFormat:@"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"%@\" and identifier \"%@\"", _team, identifier];
    SecRequirementRef value = NULL;
    if (SecRequirementCreateWithString((__bridge CFStringRef)text, kSecCSDefaultFlags, &value) != errSecSuccess) return NULL;
    return value;
}
- (NSData *)checkBundle:(NSString *)path identifier:(NSString *)identifier release:(NSString *)release role:(unsigned)role {
    SecRequirementRef requirement = [self requirement:identifier]; SecStaticCodeRef code = NULL; NSData *hash = nil;
    @try {
        if (!requirement || ![self checkContext] || SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:path], kSecCSDefaultFlags, &code) != errSecSuccess
            || SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSRestrictSymlinks, requirement) != errSecSuccess) return nil;
        NSString *leaf = role == 0 ? @"milvago-safari-app" : role == 1 ? @"milvago-safari-extension" : @"milvago-network-proxy";
        hash = codeInfo(code, [path stringByAppendingFormat:@"/Contents/MacOS/%@", leaf], identifier, release, entitlements(_team, _edition, role));
        if (![self checkContext]) hash = nil;
    } @finally { if (code) CFRelease(code); if (requirement) CFRelease(requirement); }
    return hash;
}
+ (instancetype)openWithCheck:(MLVActivationCheck *)check {
    return [self openForRetirement:NO check:check];
}
+ (instancetype)openForRetirement {
    MLVActivationCheck unused;
    return [self openForRetirement:YES check:&unused];
}
+ (instancetype)openForRetirement:(BOOL)retirement check:(MLVActivationCheck *)check {
    if (!check) return nil;
    *check = MLVCheckProcess;
    MLVActivationIdentity *value = [self new];
    if (!value) return nil;
    value->_retirement = retirement;
    @try {
        value->_team = @MILVAGO_ACTIVATION_TEAM; value->_release = @MILVAGO_ACTIVATION_RELEASE; value->_edition = @MILVAGO_ACTIVATION_EDITION;
        if (value->_team.length != 10 || [value->_team rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"] invertedSet]].location != NSNotFound
            || mlv_activation_compare_versions(value->_release.UTF8String, value->_release.UTF8String) != 0
            || (![value->_edition isEqual:@"community"] && ![value->_edition isEqual:@"commercial"])
            || geteuid() == 0 || getuid() != geteuid()) return nil;
        unsigned edition = [value->_edition isEqual:@"community"] ? 0 : 1;
        value->_appPath = [NSString stringWithUTF8String:mlv_application_path(edition)];
        value->_appIdentifier = [@"ai.milvago." stringByAppendingString:value->_edition];
        value->_providerIdentifier = [value->_appIdentifier stringByAppendingString:@".network-proxy"];
        value->_providerPath = [value->_appPath stringByAppendingFormat:@"/Contents/Library/SystemExtensions/%@.systemextension", value->_providerIdentifier];
        char process[PROC_PIDPATHINFO_MAXSIZE] = {0}; int length = proc_pidpath(getpid(), process, sizeof(process));
        NSString *expected = [value->_appPath stringByAppendingString:@"/Contents/MacOS/milvago-safari-app"];
        if (length <= 0 || (size_t)length >= sizeof(process) || !memchr(process, 0, sizeof(process)) || strcmp(process, expected.UTF8String)) return nil;
        *check = MLVCheckAnchor;
        value->_anchor = mlv_application_open(edition);
        const struct mach_header *header = _dyld_get_image_header(0);
        if (!value->_anchor || !header) return nil;
        *check = MLVCheckRuntime;
        int32_t admitted = retirement
            ? mlv_identity_application_retirement_open(edition, value->_team.UTF8String, value->_release.UTF8String,
                (uint32_t)header->cputype, &value->_expectedInput, &value->_expected)
            : mlv_identity_application_expected_open(edition, value->_team.UTF8String, value->_release.UTF8String,
                (uint32_t)header->cputype, &value->_expectedInput, &value->_expected);
        if (admitted != 0) return nil;
        *check = MLVCheckInstalled;
        mlv_identity_observation installed[3] = {0};
        if (mlv_identity_application_installed_open(&value->_expected.application, &value->_installed, installed) != 0) return nil;
        *check = MLVCheckContext;
        value->_appRequirement = [value requirement:value->_appIdentifier];
        if (!value->_anchor || !value->_appRequirement || SecCodeCopySelf(kSecCSDefaultFlags, &value->_running) != errSecSuccess || ![value checkContext]) return nil;
        *check = MLVCheckSignature;
        NSData *disk = [value checkBundle:value->_appPath identifier:value->_appIdentifier release:value->_release role:0];
        NSData *live = codeInfo((SecStaticCodeRef)value->_running, expected, value->_appIdentifier, value->_release, entitlements(value->_team, value->_edition, 0));
        if (!disk || ![disk isEqual:live] || ![disk isEqual:[NSData dataWithBytes:value->_expected.application.cdhashes[0] length:20]]) return nil;
        *check = MLVCheckSafari;
        NSString *safari = [value->_appPath stringByAppendingString:@"/Contents/PlugIns/Milvago Safari.appex"];
        NSData *safariHash = [value checkBundle:safari identifier:[value->_appIdentifier stringByAppendingString:@".safari-extension"] release:value->_release role:1];
        if (![safariHash isEqual:[NSData dataWithBytes:value->_expected.application.cdhashes[1] length:20]]) return nil;
        *check = MLVCheckProvider;
        value->_providerHash = [value checkBundle:value->_providerPath identifier:value->_providerIdentifier release:value->_release role:2];
        if (![value->_providerHash isEqual:[NSData dataWithBytes:value->_expected.application.cdhashes[2] length:20]] || ![value checkContext]) return nil;
        *check = MLVCheckNone;
        return value;
    } @catch (NSException *exception) { (void)exception; return nil; }
}
- (BOOL)recheck { return !_retirement && [self checkContext]; }
- (BOOL)recheckRetirement { return _retirement && [self checkContext]; }
- (BOOL)checkContext {
    if (_broken) return NO;
    // Root retirement revokes the active authorization input. It must break
    // this context without poisoning a separately admitted retirement context.
    BOOL input = _expectedInput && (_retirement ? mlv_identity_application_retirement_check(_expectedInput)
        : mlv_identity_application_expected_check(_expectedInput)) == 0;
    if (!input) { _broken = YES; return NO; }
    BOOL valid = _anchor && _running && _appRequirement && _installed
        && mlv_identity_application_delivery_check(_installed) == 0 && mlv_application_recheck(_anchor)
        && SecCodeCheckValidity(_running, kSecCSDefaultFlags, _appRequirement) == errSecSuccess;
    if (!valid) { _broken = YES; mlv_application_invalidate(); }
    return valid;
}
/* The OS copy is a separate tree. Never treat its URL as the application's
 * retained anchor, or let its spelling select an arbitrary signature target. */
- (NSData *)systemProvider:(OSSystemExtensionProperties *)properties {
    NSURL *url = properties.URL; NSString *path = url.path;
    if (![self checkContext] || !url.isFileURL || ![properties.bundleIdentifier isEqual:_providerIdentifier]
        || ![properties.bundleVersion isEqual:properties.bundleShortVersion]
        || mlv_activation_compare_versions(properties.bundleVersion.UTF8String, properties.bundleVersion.UTF8String) != 0) return nil;
    if ([path isEqual:_providerPath]) return [self checkBundle:path identifier:_providerIdentifier release:properties.bundleVersion role:2];
    NSArray *parts = path.pathComponents;
    if (parts.count != 5 || ![parts[0] isEqual:@"/"] || ![parts[1] isEqual:@"Library"] || ![parts[2] isEqual:@"SystemExtensions"]
        || ![parts[4] isEqual:[_providerIdentifier stringByAppendingString:@".systemextension"]]
        || ![path isEqual:path.stringByStandardizingPath]) return nil;
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:parts[3]];
    if (!uuid || ![uuid.UUIDString.lowercaseString isEqual:[parts[3] lowercaseString]]) return nil;
    int fds[5] = {-1,-1,-1,-1,-1}; struct stat initial[5]; NSData *hash = nil; BOOL valid = YES;
    @try {
        for (unsigned i = 0; i < 5; i++) {
            int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
            fds[i] = i ? openat(fds[i-1], [parts[i] fileSystemRepresentation], flags) : open("/", flags);
            if (fds[i] < 0 || !directory(fds[i], &initial[i])) { valid = NO; break; }
        }
        if (valid && mlv_safari_tree(fds[4], 0)) hash = [self checkBundle:path identifier:_providerIdentifier release:properties.bundleVersion role:2];
        for (unsigned i = 0; hash && i < 5; i++) {
            struct stat current, named;
            if (!directory(fds[i], &current) || !same(&initial[i], &current)
                || (i && (fstatat(fds[i-1], [parts[i] fileSystemRepresentation], &named, AT_SYMLINK_NOFOLLOW) || !same(&initial[i], &named)))) hash = nil;
        }
        if (hash && (!mlv_safari_tree(fds[4], 0) || ![self checkContext])) hash = nil;
    } @finally { for (int i = 4; i >= 0; i--) if (!closeOwned(&fds[i])) hash = nil; }
    return hash;
}
- (BOOL)currentProvider:(OSSystemExtensionProperties *)properties {
    return [self recheck] && properties.isEnabled && !properties.isAwaitingUserApproval && !properties.isUninstalling
        && [properties.bundleVersion isEqual:_release] && [[self systemProvider:properties] isEqual:_providerHash];
}
- (BOOL)retiringProvider:(OSSystemExtensionProperties *)properties {
    return [self recheckRetirement] && !properties.isUninstalling
        && [self systemProvider:properties] != nil && [self recheckRetirement];
}
- (BOOL)mayReplace:(OSSystemExtensionProperties *)existing with:(OSSystemExtensionProperties *)incoming {
    if (![self recheck] || existing.isUninstalling || ![incoming.URL.path isEqual:_providerPath] || ![incoming.bundleVersion isEqual:_release]
        || ![[self systemProvider:incoming] isEqual:_providerHash]) return NO;
    NSData *previous = [self systemProvider:existing];
    int order = mlv_activation_compare_versions(existing.bundleVersion.UTF8String, _release.UTF8String);
    return previous && (order == -1 || (order == 0 && [previous isEqual:_providerHash]));
}
@end
