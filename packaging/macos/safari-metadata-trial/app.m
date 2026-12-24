#import <Cocoa/Cocoa.h>
#import <SafariServices/SafariServices.h>

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [SFSafariApplication showPreferencesForExtensionWithIdentifier:@"ai.milvago.community.metadata-trial.extension"
          completionHandler:^(NSError *error) { dispatch_async(dispatch_get_main_queue(), ^{
              if (error) {
                  NSAlert *alert = [NSAlert new];
                  alert.messageText = @"Ouvre Safari → Réglages → Extensions pour activer Milvago, essai local.";
                  [alert runModal];
              }
              [app terminate:nil];
          }); }];
        [app run];
    }
    return 0;
}
