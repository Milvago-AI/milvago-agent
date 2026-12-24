#import <Foundation/Foundation.h>
@class MLVNetworkLifecycle;
NS_ASSUME_NONNULL_BEGIN
@interface MLVDeactivationController : NSObject
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithLifecycle:(MLVNetworkLifecycle *)lifecycle;
@property(copy, nullable) void (^changed)(void);
@property(readonly) NSString *statusKey;
@property(readonly) BOOL mayBegin;
@property(readonly) BOOL hasBegun;
- (void)begin;
@end
NS_ASSUME_NONNULL_END
