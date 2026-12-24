#import <AppKit/AppKit.h>
#import <dispatch/dispatch.h>
#include "review-ui.h"

// No contextual Services, spelling, link handling or writing assistance receives
// private text. Native text is always inserted literally, never parsed as markup.
@interface MLVPrivateText : NSTextView
@end
@implementation MLVPrivateText
- (NSMenu *)menuForEvent:(NSEvent *)event { return nil; }
- (id)validRequestorForSendType:(NSPasteboardType)send returnType:(NSPasteboardType)receive { return nil; }
@end

@interface MLVReview : NSObject <NSWindowDelegate,NSApplicationDelegate>
@property (strong) NSWindow *window;
@property (strong) NSButton *cancel;
@property (strong) NSButton *approve;
@property (strong) NSTextField *status;
@property (strong) NSArray<NSString *> *labels;
@property (strong) NSTimer *timer;
@property (strong) dispatch_group_t worker;
@property void *context;
@property MLVRespond respond;
@property MLVRemaining remaining;
@property BOOL busy;
@property BOOL done;
@end
@implementation MLVReview
- (void)finish:(int32_t)result {
    self.done=YES; self.busy=NO; [self.timer invalidate];
    self.status.stringValue=self.labels[8+(result>=0&&result<=3?result:3)];
    self.cancel.title=self.labels[12]; self.cancel.enabled=YES;
    // Keep the outcome visible briefly, but do not retain private text awaiting
    // another click after the original one-use decision has completed.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC),dispatch_get_main_queue(),^{[self close];});
}
- (void)choose:(int32_t)action {
    if(self.busy||self.done)return;
    self.busy=YES; self.cancel.enabled=NO; self.approve.enabled=NO;
    self.status.stringValue=self.labels[7]; [self.timer invalidate];
    void *context=self.context; MLVRespond respond=self.respond;
    dispatch_group_async(self.worker,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        int32_t result=respond(context,action);
        dispatch_async(dispatch_get_main_queue(),^{[self finish:result];});
    });
}
- (void)close {
    if(!self.done){[self choose:0];return;}
    [self.timer invalidate]; [self.window orderOut:nil]; [NSApp stop:nil];
    [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined location:NSZeroPoint
        modifierFlags:0 timestamp:0 windowNumber:0 context:nil subtype:0 data1:0 data2:0] atStart:NO];
}
- (void)cancelAction:(id)sender { if(self.done)[self close];else[self choose:0]; }
- (void)approveAction:(id)sender { [self choose:1]; }
- (BOOL)windowShouldClose:(NSWindow *)sender { [self close]; return NO; }
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender { [self close];return NSTerminateCancel; }
- (void)tick {
    if(self.busy||self.done)return;
    uint64_t left=self.remaining(self.context);
    if(left==0){[self choose:2];return;}
    self.status.stringValue=[NSString stringWithFormat:@"⏳ %llu s",(unsigned long long)((left+999)/1000)];
}
@end

static NSString *decode(MLVSlice value,size_t limit) {
    if(value.length>limit||(!value.bytes&&value.length))return nil;
    if(!value.length)return @"";
    return [[NSString alloc] initWithBytes:value.bytes length:value.length encoding:NSUTF8StringEncoding];
}
static void append(NSMutableAttributedString *body,NSString *value,BOOL label) {
    [body appendAttributedString:[[NSAttributedString alloc] initWithString:value attributes:@{
        NSFontAttributeName:label?[NSFont boldSystemFontOfSize:13]:[NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular],
        NSForegroundColorAttributeName:NSColor.labelColor}]];
}
int32_t mlv_review_language(void) {
    @autoreleasepool{
        NSString *tag=NSLocale.preferredLanguages.firstObject.lowercaseString;
        NSString *language=[[tag componentsSeparatedByCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"-_"]] firstObject];
        if([language isEqualToString:@"fr"])return 1;
        if([language isEqualToString:@"es"])return 2;
        if([language isEqualToString:@"pt"])return 3;
        return 0;
    }
}
int32_t mlv_review_run(MLVSlice host,MLVSlice reason,const MLVSlice *texts,size_t text_count,
    int32_t transformed,const MLVSlice *labels,size_t label_count,void *context,MLVRespond respond,MLVRemaining remaining) {
    if(!NSThread.isMainThread||!context||!respond||!remaining||label_count!=13||!labels||text_count>2048||(!texts&&text_count))return 1;
    @autoreleasepool{
        MLVReview *controller=[MLVReview new]; controller.worker=dispatch_group_create();
        @try{
            NSString *destination=decode(host,253),*explanation=decode(reason,32768*8);
            if(!destination||!explanation)return 1;
            NSMutableArray<NSString *> *strings=[NSMutableArray new];
            for(size_t i=0;i<label_count;i++){NSString *s=decode(labels[i],1024);if(!s)return 1;[strings addObject:s];}
            NSMutableArray<NSString *> *values=[NSMutableArray new];size_t total=0;
            for(size_t i=0;i<text_count;i++){
                if(texts[i].length>2*1024*1024-total)return 1;total+=texts[i].length;
                NSString *s=decode(texts[i],2*1024*1024);if(!s)return 1;[values addObject:s];
            }
            [NSApplication sharedApplication];
            if(![NSApp setActivationPolicy:NSApplicationActivationPolicyRegular])return 1;
            controller.labels=strings;controller.context=context;controller.respond=respond;controller.remaining=remaining;
            NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,760,600)
                styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskResizable
                backing:NSBackingStoreBuffered defer:NO];
            controller.window=window;window.delegate=controller;window.title=strings[0];
            window.releasedWhenClosed=NO;window.restorable=NO;window.minSize=NSMakeSize(520,360);
            NSView *content=window.contentView;
            NSTextField *destinationField=[NSTextField labelWithString:[NSString stringWithFormat:@"%@: %@",strings[1],destination]];
            destinationField.translatesAutoresizingMaskIntoConstraints=NO;destinationField.lineBreakMode=NSLineBreakByCharWrapping;
            destinationField.maximumNumberOfLines=0;
            NSScrollView *scroll=[NSScrollView new];scroll.translatesAutoresizingMaskIntoConstraints=NO;
            scroll.hasVerticalScroller=YES;scroll.hasHorizontalScroller=YES;scroll.borderType=NSBezelBorder;
            MLVPrivateText *view=[[MLVPrivateText alloc] initWithFrame:NSMakeRect(0,0,700,440)];
            view.editable=NO;view.selectable=NO;view.richText=NO;view.importsGraphics=NO;view.allowsUndo=NO;
            view.continuousSpellCheckingEnabled=NO;view.grammarCheckingEnabled=NO;
            view.automaticSpellingCorrectionEnabled=NO;view.automaticTextReplacementEnabled=NO;
            view.automaticTextCompletionEnabled=NO;view.automaticDataDetectionEnabled=NO;
            view.automaticLinkDetectionEnabled=NO;view.enabledTextCheckingTypes=0;
            view.writingToolsBehavior=NSWritingToolsBehaviorNone;
            view.verticallyResizable=YES;view.horizontallyResizable=YES;
            view.minSize=NSZeroSize;view.maxSize=NSMakeSize(CGFLOAT_MAX,CGFLOAT_MAX);
            view.autoresizingMask=NSViewWidthSizable;
            view.textContainer.containerSize=NSMakeSize(CGFLOAT_MAX,CGFLOAT_MAX);
            view.textContainer.widthTracksTextView=NO;
            NSMutableAttributedString *body=[[NSMutableAttributedString alloc] initWithString:@""];
            append(body,[strings[2] stringByAppendingString:@"\n"],YES);append(body,explanation,NO);
            append(body,@"\n\n",NO);if(transformed)append(body,[strings[4] stringByAppendingString:@"\n\n"],YES);
            append(body,[strings[3] stringByAppendingString:@"\n"],YES);
            for(NSUInteger i=0;i<values.count;i++){
                append(body,[NSString stringWithFormat:@"\n[%lu/%lu]\n",(unsigned long)(i+1),(unsigned long)values.count],YES);
                append(body,values[i],NO);append(body,@"\n",NO);
            }
            [view.textStorage setAttributedString:body];scroll.documentView=view;
            controller.status=[NSTextField wrappingLabelWithString:@""];controller.status.translatesAutoresizingMaskIntoConstraints=NO;
            controller.cancel=[NSButton buttonWithTitle:strings[5] target:controller action:@selector(cancelAction:)];
            controller.approve=[NSButton buttonWithTitle:strings[6] target:controller action:@selector(approveAction:)];
            controller.cancel.translatesAutoresizingMaskIntoConstraints=NO;controller.approve.translatesAutoresizingMaskIntoConstraints=NO;
            controller.cancel.keyEquivalent=@"\033";controller.approve.keyEquivalent=@"";
            for(NSView *item in @[destinationField,scroll,controller.status,controller.cancel,controller.approve])[content addSubview:item];
            [NSLayoutConstraint activateConstraints:@[
                [destinationField.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],
                [destinationField.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],
                [destinationField.topAnchor constraintEqualToAnchor:content.topAnchor constant:16],
                [scroll.topAnchor constraintEqualToAnchor:destinationField.bottomAnchor constant:12],
                [scroll.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],
                [scroll.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],
                [scroll.bottomAnchor constraintEqualToAnchor:controller.status.topAnchor constant:-12],
                [controller.status.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],
                [controller.status.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],
                [controller.status.bottomAnchor constraintEqualToAnchor:controller.cancel.topAnchor constant:-12],
                [controller.cancel.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-16],
                [controller.approve.centerYAnchor constraintEqualToAnchor:controller.cancel.centerYAnchor],
                [controller.approve.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],
                [controller.cancel.trailingAnchor constraintEqualToAnchor:controller.approve.leadingAnchor constant:-12]]];
            [window center];[window makeKeyAndOrderFront:nil];[window makeFirstResponder:controller.cancel];
            [NSApp setDelegate:controller];[NSApp activate];
            controller.timer=[NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *timer){[controller tick];}];
            [controller tick];[NSApp run];
        }@catch(NSException *exception){return 1;}
        @finally{
            [controller.timer invalidate];
            // The background callback never waits for the main queue. Its
            // context cannot be freed even if AppKit exits via an exception.
            dispatch_group_wait(controller.worker,DISPATCH_TIME_FOREVER);
            controller.done=YES;controller.context=NULL;[controller.window orderOut:nil];
            [NSApp setDelegate:nil];
        }
    }return 0;
}
