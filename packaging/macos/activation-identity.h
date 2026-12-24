#import <Foundation/Foundation.h>
@class OSSystemExtensionProperties;
NS_ASSUME_NONNULL_BEGIN
@interface MLVActivationIdentity : NSObject
@property(readonly) NSString *providerIdentifier;
+ (nullable instancetype)open;
+ (nullable instancetype)openForRetirement;
- (BOOL)recheck;
- (BOOL)recheckRetirement;
- (BOOL)currentProvider:(OSSystemExtensionProperties *)properties;
- (BOOL)retiringProvider:(OSSystemExtensionProperties *)properties;
- (BOOL)mayReplace:(OSSystemExtensionProperties *)existing with:(OSSystemExtensionProperties *)incoming;
@end
NS_ASSUME_NONNULL_END
