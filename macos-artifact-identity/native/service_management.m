#import <Foundation/Foundation.h>
#import <ServiceManagement/ServiceManagement.h>

int mlv_legacy_service_status(const char *path) {
    @autoreleasepool {
        @try {
            NSString *name = [NSString stringWithUTF8String:path];
            if (name == nil) return -1;
            NSURL *url = [NSURL fileURLWithPath:name isDirectory:NO];
            switch ([SMAppService statusForLegacyURL:url]) {
                case SMAppServiceStatusNotRegistered: return 0;
                case SMAppServiceStatusEnabled: return 1;
                case SMAppServiceStatusRequiresApproval: return 2;
                case SMAppServiceStatusNotFound: return 3;
            }
        } @catch (NSException *exception) {
            (void)exception;
        }
        return -1;
    }
}
