#import <Foundation/Foundation.h>
@class MLVNetworkLifecycle;
NS_ASSUME_NONNULL_BEGIN
@interface MLVActivationController : NSObject
- (instancetype)init NS_UNAVAILABLE;
- (instancetype)initWithLifecycle:(MLVNetworkLifecycle *)lifecycle;
@property(copy, nullable) void (^changed)(void);
@property(readonly) NSString *statusText;
@property(readonly) BOOL mayBegin;
- (void)begin;
@end
NS_ASSUME_NONNULL_END
