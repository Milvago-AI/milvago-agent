/* Exact production predicates with a small, typed CF value model. This does
 * not execute Foundation, verify signatures or qualify native App Sandbox. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef long CFIndex;
typedef struct Value Value;
struct Value{unsigned kind;const char *text;const Value *const *items;CFIndex count;const char *const *keys;};
enum{String=1,Array,Dictionary,Boolean,Number,Data};
typedef const Value *CFTypeRef;
typedef const Value *CFStringRef;
typedef const Value *CFDictionaryRef;
#define CFSTR(text_) (&(const Value){.kind=String,.text=(text_)})
#define kCFStringEncodingUTF8 1
static const Value yes={.kind=Boolean},number_one={.kind=Number},image={.kind=Data};
#define kCFBooleanTrue (&yes)
static unsigned CFGetTypeID(CFTypeRef value){assert(value);return value->kind;}
static unsigned CFStringGetTypeID(void){return String;}
static unsigned CFArrayGetTypeID(void){return Array;}
static unsigned CFDictionaryGetTypeID(void){return Dictionary;}
static CFIndex CFStringGetLength(CFTypeRef value){assert(value->kind==String);return (CFIndex)strlen(value->text);}
static int CFStringGetCString(CFTypeRef value,char *out,size_t maximum,int encoding){
    assert(value->kind==String&&encoding==kCFStringEncodingUTF8);
    size_t length=strlen(value->text);if(length>=maximum)return 0;memcpy(out,value->text,length+1);return 1;
}
static CFIndex CFArrayGetCount(CFTypeRef value){assert(value->kind==Array);return value->count;}
static CFTypeRef CFArrayGetValueAtIndex(CFTypeRef value,CFIndex index){assert(value->kind==Array&&index>=0&&index<value->count);return value->items[index];}
static CFIndex CFDictionaryGetCount(CFDictionaryRef value){assert(value->kind==Dictionary);return value->count;}
static CFTypeRef CFDictionaryGetValue(CFDictionaryRef value,CFStringRef key){
    assert(value->kind==Dictionary&&key->kind==String);
    for(CFIndex i=0;i<value->count;i++)if(!strcmp(value->keys[i],key->text))return value->items[i];return NULL;
}
/* Only the field read by this predicate is modeled; this is not a native ABI. */
typedef struct{char team[11];}mlv_identity_expected;

/* PRODUCTION_STRING_EQUAL */
/* PRODUCTION_GET */
/* PRODUCTION_EXACT_STRINGS */
/* PRODUCTION_APPLICATION_ENTITLEMENTS */

static unsigned checks=0;
static void expect(CFDictionaryRef value,const mlv_identity_expected *expected,const char *identifier,int result){
    int actual=application_entitlements(value,expected,identifier);checks++;
    if(actual!=result){fprintf(stderr,"application entitlement case %u: expected%d observed%d\n",checks,result,actual);exit(2);}
}
int main(int argc,char **argv){
    const int baseline=argc==2&&!strcmp(argv[1],"--baseline");assert(argc==1||baseline);
    mlv_identity_expected expected={.team="AAAAAAAAAA"};
    const char *names[]={"com.apple.application-identifier","com.apple.developer.team-identifier",
        "com.apple.developer.networking.networkextension","com.apple.developer.system-extension.install",
        "com.apple.security.app-sandbox","com.apple.security.application-groups","unexpected"};
    for(unsigned edition=0;edition<2;edition++){
        char identifier[96],application[128],other[128],browser[128],provider[128];
        assert(snprintf(identifier,sizeof(identifier),"ai.milvago.%s",edition?"commercial":"community")>0);
        assert(snprintf(application,sizeof(application),"AAAAAAAAAA.%s",identifier)>0);
        assert(snprintf(other,sizeof(other),"AAAAAAAAAA.ai.milvago.%s",edition?"community":"commercial")>0);
        assert(snprintf(browser,sizeof(browser),"%s.browser",application)>0);
        assert(snprintf(provider,sizeof(provider),"%s.network-proxy",application)>0);
        Value app={.kind=String,.text=application},team={.kind=String,.text="AAAAAAAAAA"};
        Value network={.kind=String,.text="app-proxy-provider-systemextension"};
        const Value *net_items[]={&network},*group_items[]={&app,&app};
        Value net_array={.kind=Array,.items=net_items,.count=1},group_array={.kind=Array,.items=group_items,.count=1};
        const Value *values[]={&app,&team,&net_array,&yes,&yes,&group_array,&yes};
        Value dictionary={.kind=Dictionary,.items=values,.count=6,.keys=names};
        if(baseline){
            int correct=application_entitlements(&dictionary,&expected,identifier);dictionary.count=5;
            int legacy=application_entitlements(&dictionary,&expected,identifier);
            printf("APP_GROUP_BASELINE:%u:%d:%d\n",edition,correct,legacy);continue;
        }
        expect(&dictionary,&expected,identifier,1);
        dictionary.count=5;expect(&dictionary,&expected,identifier,0);dictionary.count=6;
        expect(NULL,&expected,identifier,0);expect(&image,&expected,identifier,0);
        for(unsigned i=0;i<6;i++){
            const char *altered[6];for(unsigned j=0;j<6;j++)altered[j]=names[j];altered[i]="unexpected";
            dictionary.keys=altered;expect(&dictionary,&expected,identifier,0);
        }
        dictionary.keys=names;dictionary.count=7;expect(&dictionary,&expected,identifier,0);dictionary.count=6;
        values[5]=&app;expect(&dictionary,&expected,identifier,0);values[5]=&group_array;
        group_array.count=0;expect(&dictionary,&expected,identifier,0);group_array.count=2;expect(&dictionary,&expected,identifier,0);group_array.count=1;
        for(const Value *bad[] = {&image,&yes,&number_one},**value=bad;value!=bad+3;value++){
            group_items[0]=*value;expect(&dictionary,&expected,identifier,0);
        }
        const char *wrong[]={"BBBBBBBBBB.ai.milvago.community",other,browser,provider,"AAAAAAAAAA.ai.milvago.*","group.ai.milvago.community"};
        for(unsigned i=0;i<6;i++){Value bad={.kind=String,.text=wrong[i]};group_items[0]=&bad;expect(&dictionary,&expected,identifier,0);}
        group_items[0]=&app;Value bad={.kind=String,.text="other"};
        values[0]=&bad;expect(&dictionary,&expected,identifier,0);values[0]=&app;
        values[1]=&bad;expect(&dictionary,&expected,identifier,0);values[1]=&team;
        values[2]=&network;expect(&dictionary,&expected,identifier,0);values[2]=&net_array;
        values[3]=&number_one;expect(&dictionary,&expected,identifier,0);values[3]=&yes;
        values[4]=&number_one;expect(&dictionary,&expected,identifier,0);values[4]=&yes;
        expect(&dictionary,&expected,identifier,1);
    }
    if(!baseline){assert(checks==58);puts("APP_GROUP_PORTABLE_OK:58");}
    return 0;
}
