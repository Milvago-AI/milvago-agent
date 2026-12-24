#import <Foundation/Foundation.h>
#import <SafariServices/SafariServices.h>
#import <Security/Security.h>

static NSDictionary *query(void) {
    return @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService:@"ai.milvago.community.metadata-trial",
             (__bridge id)kSecAttrAccount:@"localhost:4020",
             (__bridge id)kSecAttrSynchronizable:@NO};
}
static BOOL validIdentity(NSDictionary *identity) {
    if (![identity isKindOfClass:NSDictionary.class] || identity.count != 3) return NO;
    NSString *device = identity[@"device_id"], *token = identity[@"credential"], *key = identity[@"public_key"];
    if (![device isKindOfClass:NSString.class] || ![[NSUUID alloc] initWithUUIDString:device] ||
        ![token isKindOfClass:NSString.class] || token.length != 43 || ![key isKindOfClass:NSString.class] || key.length != 44) return NO;
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"];
    return [token rangeOfCharacterFromSet:allowed.invertedSet].location == NSNotFound &&
           [[NSData alloc] initWithBase64EncodedString:key options:0].length == 32;
}
static NSDictionary *handle(id message) {
    NSDictionary *failure = @{@"ok":@NO};
    if (![message isKindOfClass:NSDictionary.class]) return failure;
    NSMutableDictionary *item = [query() mutableCopy];
    if ([message[@"op"] isEqual:@"load"] && [message count] == 1) {
        item[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)item, &result);
        if (status == errSecItemNotFound) return @{@"ok":@YES};
        NSData *data = CFBridgingRelease(result);
        if (status != errSecSuccess || !data || data.length > 1024) return failure;
        id identity = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        return validIdentity(identity) ? @{@"ok":@YES, @"identity":identity} : failure;
    }
    if ([message[@"op"] isEqual:@"create"] && [message count] == 2 && validIdentity(message[@"identity"])) {
        item[(__bridge id)kSecValueData] = [NSJSONSerialization dataWithJSONObject:message[@"identity"] options:0 error:nil];
        item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        return @{@"ok":@(SecItemAdd((__bridge CFDictionaryRef)item, NULL) == errSecSuccess)};
    }
    return failure;
}
@interface MetadataTrialHandler : NSObject <NSExtensionRequestHandling>
@end
@implementation MetadataTrialHandler
- (void)beginRequestWithExtensionContext:(NSExtensionContext *)context {
    NSExtensionItem *request = context.inputItems.firstObject;
    id message = [request isKindOfClass:NSExtensionItem.class] ? request.userInfo[SFExtensionMessageKey] : nil;
    NSExtensionItem *reply = [NSExtensionItem new];
    reply.userInfo = @{SFExtensionMessageKey:handle(message)};
    [context completeRequestReturningItems:@[reply] completionHandler:nil];
}
@end
