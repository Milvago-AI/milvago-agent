"""Portable lifecycle tests. The parent runs this only in its offline sandbox."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import importlib.util,json,os,subprocess,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('activation_fixture',HERE/'test-build-macos-native.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
HARNESS=r'''
#include "activation-state.h"
#include "deactivation-state.h"
#include "network-lifecycle.h"
#include "network-client.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
static MLVActivationState step(void) {
    MLVActivationState s={0};assert(mlv_activation_begin(&s)==1);
    assert(mlv_activation_apply(&s,1,MLVActivationValidated));return s;
}
int main(int argc,char **argv) {
    assert(argc==2); int test=atoi(argv[1]);MLVActivationState s={0};
    if(test==0){
        s=step();assert(mlv_activation_apply(&s,1,MLVActivationNeedsApproval));
        assert(mlv_activation_pending(&s));assert(!mlv_activation_begin(&s));
        assert(mlv_activation_apply(&s,1,MLVActivationInstalled));
        assert(!mlv_activation_apply(&s,1,MLVActivationDidConnect));
        assert(mlv_activation_apply(&s,1,MLVActivationVerified));
        assert(mlv_activation_apply(&s,1,MLVActivationSave));
        assert(mlv_activation_apply(&s,1,MLVActivationSaved));
        assert(mlv_activation_apply(&s,1,MLVActivationReady));
        assert(mlv_activation_apply(&s,1,MLVActivationStarted));
        assert(s.stage==MLVActivationConnecting);assert(!mlv_activation_begin(&s));
        assert(mlv_activation_apply(&s,1,MLVActivationDidConnect));assert(s.stage==MLVActivationConnected);
        assert(mlv_activation_apply(&s,1,MLVActivationReasserting));assert(s.stage==MLVActivationConnecting);
        assert(mlv_activation_apply(&s,1,MLVActivationWillDisconnect));
        assert(mlv_activation_apply(&s,1,MLVActivationDidDisconnect));assert(mlv_activation_begin(&s)==2);
    }else if(test==1){
        s=step();assert(mlv_activation_apply(&s,1,MLVActivationNeedsReboot));
        assert(!mlv_activation_begin(&s));assert(!mlv_activation_pending(&s));
        for(int e=0;e<MLVActivationEventCount;e++)assert(!mlv_activation_apply(&s,1,e));
    }else if(test==2){
        assert(mlv_activation_begin(&s)==1);assert(mlv_activation_apply(&s,1,MLVActivationError));
        assert(s.stage==MLVActivationFailed);
        for(unsigned i=1;i<=10;i++)assert(mlv_activation_diagnostic(&s,i)==i);
        assert(!mlv_activation_diagnostic(NULL,MLVCheckRuntime));
        assert(!mlv_activation_diagnostic(&s,MLVCheckNone));
        assert(!mlv_activation_diagnostic(&s,11));
        assert(!mlv_activation_diagnostic(&s,(MLVActivationCheck)-1));
        assert(mlv_activation_begin(&s)==2);
        assert(!mlv_activation_diagnostic(&s,MLVCheckRuntime));
        for(int e=0;e<MLVActivationEventCount;e++)assert(!mlv_activation_apply(&s,1,e));
        assert(s.stage==MLVActivationValidating);assert(mlv_activation_apply(&s,2,MLVActivationValidated));
        assert(mlv_activation_apply(&s,2,MLVActivationError));assert(s.stage==MLVActivationReconcile);
        assert(!mlv_activation_diagnostic(&s,MLVCheckAuthorization));
        assert(!mlv_activation_begin(&s));
    }else if(test==3){
        for(int stage=0;stage<MLVActivationStageCount;stage++){
            s=(MLVActivationState){42,stage,0};MLVActivationState before=s;
            assert(!mlv_activation_apply(&s,0,MLVActivationDidConnect));assert(s.generation==before.generation && s.stage==before.stage && s.connection_observed==before.connection_observed);
            assert(!mlv_activation_apply(&s,41,MLVActivationDidConnect));assert(s.generation==before.generation && s.stage==before.stage && s.connection_observed==before.connection_observed);
            assert(!mlv_activation_apply(&s,43,MLVActivationDidConnect));assert(s.generation==before.generation && s.stage==before.stage && s.connection_observed==before.connection_observed);
            assert(!mlv_activation_apply(&s,42,MLVActivationEventCount));assert(!mlv_activation_apply(&s,42,-1));
        }
        assert(!mlv_activation_begin(NULL));assert(!mlv_activation_apply(NULL,1,0));assert(!mlv_activation_pending(NULL));
        s=(MLVActivationState){UINT64_MAX,MLVActivationIdle,0};assert(!mlv_activation_begin(&s));
        s=(MLVActivationState){1,MLVActivationStageCount,0};assert(!mlv_activation_begin(&s));assert(!mlv_activation_apply(&s,1,MLVActivationError));
    }else if(test==4){
        assert(mlv_activation_compare_versions("1.9.0","1.10.0")==-1);
        assert(mlv_activation_compare_versions("2.0.0","1.999.999")==1);
        assert(mlv_activation_compare_versions("0.0.0","0.0.0")==0);
        assert(mlv_activation_compare_versions("999999999.0.0","999999998.999999999.999999999")==1);
        const char *bad[]={"","1","1.2","1.2.3.4","1.2.3 "," 1.2.3","01.2.3","1.02.3","1.2.03","1.2.-1","1.2.3-beta","1.2.1000000000","1.2.<image>","1.2.3\n",NULL};
        for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){
            assert(mlv_activation_compare_versions(bad[i],"1.2.3")==2);
            assert(mlv_activation_compare_versions("1.2.3",bad[i])==2);
        }
    }else if(test==5){
        for(int stage=MLVActivationActivating;stage<=MLVActivationDisconnecting;stage++){
            s=(MLVActivationState){2,stage,0};assert(mlv_activation_apply(&s,2,MLVActivationError));
            assert(s.stage==MLVActivationReconcile);assert(!mlv_activation_begin(&s));
            assert(!mlv_activation_apply(&s,2,MLVActivationDidConnect));
        }
    }else if(test==6){
        s=step();assert(mlv_activation_apply(&s,1,MLVActivationInstalled));
        assert(mlv_activation_apply(&s,1,MLVActivationVerified));assert(mlv_activation_apply(&s,1,MLVActivationReady));
        assert(!mlv_activation_apply(&s,1,MLVActivationSaved));assert(mlv_activation_apply(&s,1,MLVActivationDidConnect));
        assert(!mlv_activation_begin(&s));
    }else if(test==7){
        for(int stage=0;stage<MLVActivationStageCount;stage++){
            s=(MLVActivationState){0,stage,0};int allowed=stage==MLVActivationIdle||stage==MLVActivationFailed||stage==MLVActivationDisconnected;
            assert((mlv_activation_begin(&s)!=0)==allowed);
        }
    }else if(test==8){
        for(int middle=0;middle<2;middle++){
            s=step();assert(mlv_activation_apply(&s,1,MLVActivationInstalled));
            assert(mlv_activation_apply(&s,1,MLVActivationVerified));assert(mlv_activation_apply(&s,1,MLVActivationReady));
            assert(mlv_activation_apply(&s,1,MLVActivationStarted));
            if(middle)assert(mlv_activation_apply(&s,1,MLVActivationWillDisconnect));
            assert(mlv_activation_apply(&s,1,MLVActivationDidDisconnect));
            assert(s.stage==MLVActivationReconcile);assert(!mlv_activation_begin(&s));
        }
    }else if(test==9){
        MLVDeactivationState r={0};assert(mlv_deactivation_begin(&r)==1);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationValidated));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationProviderPresent));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationHasManager));
        assert(!mlv_deactivation_apply(&r,1,MLVDeactivationPreferencesRemoved));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationStopped));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationPreferencesRemoved));
        assert(r.stage==MLVDeactivationCheckingRemoval);
        assert(!mlv_deactivation_apply(&r,1,MLVDeactivationExtensionDeactivated));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationPreferencesAbsent));
        assert(r.stage==MLVDeactivationDeactivating);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationNeedsApproval));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationNeedsApproval));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationExtensionDeactivated));
        assert(r.stage==MLVDeactivationQueryingAfter);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationVerifiedAbsent));
        assert(r.stage==MLVDeactivationCheckingFinalPreferences && !mlv_deactivation_observed(&r));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationFinalPreferencesAbsent));
        assert(mlv_deactivation_observed(&r));
        assert(r.stage==MLVDeactivationRemoved);assert(!mlv_deactivation_begin(&r));
    }else if(test==10){
        MLVDeactivationState r={0};assert(mlv_deactivation_begin(&r)==1);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationValidated));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationProviderAbsent));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationNoManager));
        assert(r.stage==MLVDeactivationQueryingAfter);
        assert(!mlv_deactivation_apply(&r,1,MLVDeactivationExtensionDeactivated));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationVerifiedAbsent));
        assert(r.stage==MLVDeactivationCheckingFinalPreferences && !mlv_deactivation_observed(&r));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationFinalPreferencesAbsent));
        assert(mlv_deactivation_observed(&r));
    }else if(test==11){
        MLVDeactivationState r={0};assert(mlv_deactivation_begin(&r)==1);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationValidated));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationProviderPresent));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationNoManager));
        assert(r.stage==MLVDeactivationDeactivating);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationError));
        assert(r.stage==MLVDeactivationReconcile);assert(!mlv_deactivation_begin(&r));
        assert(!mlv_deactivation_apply(&r,1,MLVDeactivationVerifiedAbsent));
    }else if(test==12){
        MLVDeactivationState r={0};assert(mlv_deactivation_begin(&r)==1);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationValidated));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationProviderAbsent));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationHasManager));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationStopped));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationPreferencesRemoved));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationPreferencesAbsent));
        assert(r.stage==MLVDeactivationQueryingAfter);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationVerifiedAbsent));
        assert(r.stage==MLVDeactivationCheckingFinalPreferences && !mlv_deactivation_observed(&r));
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationFinalPreferencesAbsent));
        assert(mlv_deactivation_observed(&r));
    }else if(test==13){
        for(int approval=0;approval<2;approval++){
            MLVDeactivationState r={3,approval?MLVDeactivationApproval:MLVDeactivationDeactivating,1};
            assert(mlv_deactivation_apply(&r,3,MLVDeactivationNeedsReboot));
            assert(r.stage==MLVDeactivationReboot);assert(!mlv_deactivation_begin(&r));
            for(int e=0;e<MLVDeactivationEventCount;e++)assert(!mlv_deactivation_apply(&r,3,e));
        }
    }else if(test==14){
        MLVDeactivationState r={0};assert(mlv_deactivation_begin(&r)==1);
        assert(mlv_deactivation_apply(&r,1,MLVDeactivationError));assert(r.stage==MLVDeactivationFailed);
        assert(mlv_deactivation_begin(&r)==2);
        for(int stage=MLVDeactivationQueryingBefore;stage<=MLVDeactivationCheckingFinalPreferences;stage++){
            r=(MLVDeactivationState){2,stage,1};assert(mlv_deactivation_apply(&r,2,MLVDeactivationError));
            assert(r.stage==MLVDeactivationReconcile);assert(!mlv_deactivation_begin(&r));
            assert(!mlv_deactivation_apply(&r,2,MLVDeactivationVerifiedAbsent));
        }
    }else if(test==15){
        assert(!mlv_deactivation_begin(NULL));assert(!mlv_deactivation_apply(NULL,1,MLVDeactivationError));
        MLVDeactivationState r={UINT64_MAX,MLVDeactivationIdle,0};assert(!mlv_deactivation_begin(&r));
        const int invalid[]={-1,MLVDeactivationStageCount,999};
        for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){
            r=(MLVDeactivationState){1,invalid[i],0};assert(!mlv_deactivation_begin(&r));assert(!mlv_deactivation_apply(&r,1,MLVDeactivationError));
        }
        r=(MLVDeactivationState){1,MLVDeactivationIdle,2};assert(!mlv_deactivation_begin(&r));
        for(int stage=0;stage<MLVDeactivationStageCount;stage++){
            for(int e=0;e<MLVDeactivationEventCount;e++){
                r=(MLVDeactivationState){42,stage,0};MLVDeactivationState before=r;
                assert(!mlv_deactivation_apply(&r,0,e));assert(!memcmp(&r,&before,sizeof(r)));
                assert(!mlv_deactivation_apply(&r,41,e));assert(!memcmp(&r,&before,sizeof(r)));
                assert(!mlv_deactivation_apply(&r,43,e));assert(!memcmp(&r,&before,sizeof(r)));
            }
            assert(!mlv_deactivation_apply(&r,42,-1));assert(!mlv_deactivation_apply(&r,42,MLVDeactivationEventCount));
        }
    }else if(test==16){
        MLVNetworkLifecycleState n={0};assert(mlv_network_available(&n));
        uint64_t a=mlv_network_acquire(&n,MLVNetworkActivation);assert(a==1);
        assert(!mlv_network_available(&n));assert(!mlv_network_acquire(&n,MLVNetworkRetirement));
        assert(!mlv_network_release(&n,MLVNetworkRetirement,a));assert(!mlv_network_release(&n,MLVNetworkActivation,0));
        assert(mlv_network_owns(&n,MLVNetworkActivation,a));assert(mlv_network_release(&n,MLVNetworkActivation,a));
        uint64_t r=mlv_network_acquire(&n,MLVNetworkRetirement);assert(r==2);
        assert(!mlv_network_release(&n,MLVNetworkActivation,a));assert(!mlv_network_owns(&n,MLVNetworkActivation,a));
        assert(!mlv_network_acquire(&n,MLVNetworkActivation));assert(mlv_network_release(&n,MLVNetworkRetirement,r));
    }else if(test==17){
        MLVNetworkLifecycleState n={0};assert(!mlv_network_acquire(&n,MLVNetworkNone));assert(!mlv_network_acquire(&n,-1));
        uint64_t a=mlv_network_acquire(&n,MLVNetworkActivation);assert(a);
        assert(!mlv_network_quarantine(&n,MLVNetworkRetirement,a));assert(mlv_network_owns(&n,MLVNetworkActivation,a));
        assert(mlv_network_quarantine(&n,MLVNetworkActivation,a));
        assert(!mlv_network_owns(&n,MLVNetworkActivation,a));assert(!mlv_network_release(&n,MLVNetworkActivation,a));
        assert(!mlv_network_acquire(&n,MLVNetworkRetirement));assert(!mlv_network_available(&n));
        n=(MLVNetworkLifecycleState){UINT64_MAX,0,0};assert(!mlv_network_available(&n));assert(!mlv_network_acquire(&n,MLVNetworkActivation));
        n=(MLVNetworkLifecycleState){1,3,0};assert(!mlv_network_available(&n));
        n=(MLVNetworkLifecycleState){0,1,0};assert(!mlv_network_release(&n,MLVNetworkActivation,1));
        n=(MLVNetworkLifecycleState){0,0,2};assert(!mlv_network_available(&n));
        assert(!mlv_network_available(NULL));assert(!mlv_network_acquire(NULL,MLVNetworkActivation));
    }else if(test==18){
        for(int stage=0;stage<MLVDeactivationStageCount;stage++)for(int present=0;present<2;present++){
            for(int e=0;e<MLVDeactivationEventCount;e++){
                MLVDeactivationState r={5,stage,present};int accepted=mlv_deactivation_apply(&r,5,e);
                if(accepted&&r.stage==MLVDeactivationRemoved)assert(stage==MLVDeactivationCheckingFinalPreferences&&e==MLVDeactivationFinalPreferencesAbsent);
                if(accepted&&r.stage==MLVDeactivationCheckingFinalPreferences)assert(stage==MLVDeactivationQueryingAfter&&e==MLVDeactivationVerifiedAbsent);
                if(accepted&&r.stage==MLVDeactivationDeactivating)assert(present&&(stage==MLVDeactivationLoading||stage==MLVDeactivationCheckingRemoval));
                if(accepted&&r.stage==MLVDeactivationReboot)assert(e==MLVDeactivationNeedsReboot&&(stage==MLVDeactivationDeactivating||stage==MLVDeactivationApproval));
                if(stage==MLVDeactivationRemoved||stage==MLVDeactivationReconcile||stage==MLVDeactivationReboot)assert(!accepted);
            }
        }
    }else if(test>=19&&test<=28){
        uint8_t ticket[16]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}, zero[16]={0};
        uint32_t w[16]={0x4d4c564e,1,1,1,0x01020304,0x05060708,0x090a0b0c,0x0d0e0f10,
            0x10111213,0x14151617,0x18191a1b,0x1c1d1e1f,0,0,100000,30000};
        MLVNetworkReply reply;assert(mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));
        MLVNetworkClock before={1000000000,2000000000,80000}, now=before;
        if(test==19){
            uint32_t request[8];assert(mlv_network_request(MLVNetworkActivate,NULL,request));assert(!request[3]&&!request[7]);
            assert(mlv_network_request(MLVNetworkValidate,ticket,request));assert(request[3]==0x01020304&&request[6]==0x0d0e0f10&&!request[7]);
            assert(!mlv_network_request(MLVNetworkActivate,ticket,request));assert(!mlv_network_request(MLVNetworkValidate,zero,request));
            memset(ticket,255,16);assert(!mlv_network_request(MLVNetworkSettle,ticket,request));
            assert(!mlv_network_request(0,NULL,request));assert(!mlv_network_request(6,NULL,request));assert(!mlv_network_request(-1,NULL,request));
            assert(!mlv_network_request(MLVNetworkStatus,NULL,NULL));
        }else if(test==20){
            assert(!memcmp(ticket,reply.ticket,16));assert(reply.boot[0]==16&&reply.boot[15]==31);
            w[2]=6;assert(mlv_network_reply(MLVNetworkValidate,ticket,w,&reply));
            ticket[15]++;assert(!mlv_network_reply(MLVNetworkValidate,ticket,w,&reply));ticket[15]--;
            w[2]=3;w[14]=w[15]=0;assert(mlv_network_reply(MLVNetworkSettle,ticket,w,&reply));
            w[2]=1;w[3]=2;w[12]=1;assert(mlv_network_reply(MLVNetworkRetire,NULL,w,&reply));
            assert(mlv_network_permission_live(&reply,before,now));
            w[12]=0;assert(!mlv_network_reply(MLVNetworkRetire,NULL,w,&reply));
        }else if(test==21||test==22){
            uint32_t msg[35]={0}, audit[8];unsigned n=test==21?19:35,t=n-13;
            msg[0]=test==21?17U|(18U<<8):18U<<8;msg[1]=t*4;msg[2]=test==21?99:0;msg[3]=42;msg[5]=7;msg[t+1]=52;
            for(unsigned i=0;i<8;i++)msg[t+5+i]=i+1;
            int(*parse)(const uint32_t*,size_t,uint32_t,uint32_t,uint32_t*)=test==21?mlv_network_grant_envelope:mlv_network_response_envelope;
            assert(parse(msg,n,42,7,audit));assert(audit[0]==1&&audit[7]==8);
            for(unsigned size=0;size<50;size++)if(size!=n)assert(!parse(msg,size,42,7,audit));
            const unsigned fields[]={0,1,2,3,4,5,t,t+1};
            for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++){
                unsigned field=fields[i];uint32_t saved=msg[field];msg[field]=field==2?(test==21?0:99):saved^0x80000000;
                assert(!parse(msg,n,42,7,audit));msg[field]=saved;
            }
            assert(!parse(msg,n,42,0,audit));assert(!parse(msg,n,42,UINT32_MAX,audit));assert(!parse(msg,n,0,7,audit));
            memset(msg+t+5,0,32);assert(!parse(msg,n,42,7,audit));memset(msg+t+5,255,32);assert(!parse(msg,n,42,7,audit));
            assert(!parse(NULL,n,42,7,audit));assert(!parse(msg,n,42,7,NULL));
        }else if(test==23){
            for(unsigned outcome=1;outcome<=6;outcome++){
                w[2]=outcome;w[14]=w[15]=0;w[3]=1;
                if(outcome==4||outcome==5){w[3]=0;memset(w+4,0,32);}
                else {w[4]=1;w[8]=2;}
                if(outcome==1||outcome==6){w[14]=100000;w[15]=1;}
                int status=mlv_network_reply(MLVNetworkStatus,NULL,w,&reply);
                assert(status==(outcome>=2&&outcome<=5));
                if(status)assert(!mlv_network_permission_live(&reply,before,now));
            }
        }else if(test==24){
            const unsigned fields[]={0,1,2,3,12,13,14,15};
            const uint32_t bad[]={0,2,99,99,2,0x80000000,0,30001};
            for(unsigned i=0;i<8;i++){uint32_t save=w[fields[i]];w[fields[i]]=bad[i];assert(!mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));w[fields[i]]=save;}
            w[15]=0;assert(!mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));w[15]=1;
            w[14]=100000;assert(mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));
            for(unsigned start=4;start<=8;start+=4){uint32_t save[4];memcpy(save,w+start,16);memset(w+start,0,16);assert(!mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));memset(w+start,255,16);assert(!mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));memcpy(w+start,save,16);}
        }else if(test==25){
            assert(mlv_network_permission_live(&reply,before,now));
            now.continuous_ns+=30000000000ULL;assert(!mlv_network_permission_live(&reply,before,now));now=before;
            now.monotonic_ns+=30000000000ULL;assert(!mlv_network_permission_live(&reply,before,now));now=before;
            now.utc_ms=100000;assert(!mlv_network_permission_live(&reply,before,now));now=before;
            assert(mlv_network_exchange_live(before,now));now.continuous_ns+=5000000000ULL;assert(!mlv_network_exchange_live(before,now));
        }else if(test==26){
            now.continuous_ns--;assert(!mlv_network_permission_live(&reply,before,now));now=before;
            now.monotonic_ns--;assert(!mlv_network_permission_live(&reply,before,now));now=before;
            now.utc_ms--;assert(!mlv_network_permission_live(&reply,before,now));now=before;
            before.continuous_ns=0;assert(!mlv_network_exchange_live(before,now));before.continuous_ns=1000000000;
            before.utc_ms=UINT64_MAX;assert(!mlv_network_exchange_live(before,now));
            assert(!mlv_network_permission_live(NULL,now,now));
        }else if(test==27){
            // A fresh explicit Validate has its own PRE-exchange cap; the
            // old response is never re-anchored on receive or after approval.
            now.continuous_ns+=31000000000ULL;now.monotonic_ns+=31000000000ULL;now.utc_ms+=31000;
            assert(!mlv_network_permission_live(&reply,before,now));
            w[2]=6;w[14]=now.utc_ms+20000;assert(mlv_network_reply(MLVNetworkValidate,ticket,w,&reply));
            assert(!mlv_network_permission_live(&reply,before,now));
            MLVNetworkClock new_exchange=now;now.continuous_ns+=1000000;now.monotonic_ns+=1000000;now.utc_ms++;
            assert(mlv_network_permission_live(&reply,new_exchange,now));
            now.continuous_ns+=30000000000ULL;assert(!mlv_network_permission_live(&reply,new_exchange,now));
        }else if(test==28){
            w[2]=6;w[3]=2;w[12]=1;w[14]=w[15]=0;
            assert(mlv_network_reply(MLVNetworkValidate,ticket,w,&reply));
            assert(mlv_network_permission_live(&reply,before,now));
            now.utc_ms+=5000;assert(!mlv_network_permission_live(&reply,before,now));
            assert(!mlv_network_reply(MLVNetworkActivate,NULL,w,&reply));
            assert(!mlv_network_reply(MLVNetworkValidate,ticket,NULL,&reply));assert(!mlv_network_reply(MLVNetworkValidate,ticket,w,NULL));
        }
    }else if(test==29){
        for(int stage=0;stage<MLVDeactivationStageCount;stage++){
            MLVDeactivationState r={5,stage,0};assert(mlv_deactivation_observed(&r)==(stage==MLVDeactivationRemoved));
            r.generation=0;assert(!mlv_deactivation_observed(&r));
        }
        assert(!mlv_deactivation_observed(NULL));
        MLVDeactivationState r={5,MLVDeactivationQueryingAfter,0};assert(!mlv_deactivation_observed(&r));
        assert(mlv_deactivation_apply(&r,5,MLVDeactivationVerifiedAbsent));assert(!mlv_deactivation_observed(&r));
        assert(mlv_deactivation_apply(&r,5,MLVDeactivationFinalPreferencesAbsent));assert(mlv_deactivation_observed(&r));
        r.provider_present=2;assert(!mlv_deactivation_observed(&r));
    }else if(test==30){
        uint8_t ticket[16]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};uint32_t request[8];
        assert(mlv_network_request(MLVNetworkObserveRetirement,ticket,request));assert(request[2]==6&&request[3]==0x01020304&&!request[7]);
        assert(!mlv_network_request(MLVNetworkObserveRetirement,NULL,request));assert(!mlv_network_request(7,ticket,request));
        uint32_t w[16]={0x4d4c564e,1,3,2,0x01020304,0x05060708,0x090a0b0c,0x0d0e0f10,
            0x10111213,0x14151617,0x18191a1b,0x1c1d1e1f,1,0,0,0};
        MLVNetworkReply reply;assert(mlv_network_reply(MLVNetworkObserveRetirement,ticket,w,&reply));
        MLVNetworkClock clock={1,1,1};assert(!mlv_network_permission_live(&reply,clock,clock));
        for(unsigned i=0;i<16;i++){uint32_t saved=w[i];w[i]=i==3?1:i==2?1:i==12?0:saved^1;
            if(i>=8&&i<=11){w[i]=saved;continue;}
            assert(!mlv_network_reply(MLVNetworkObserveRetirement,ticket,w,&reply));w[i]=saved;
        }
        memset(ticket,0,16);assert(!mlv_network_request(MLVNetworkObserveRetirement,ticket,request));
        memset(ticket,255,16);assert(!mlv_network_request(MLVNetworkObserveRetirement,ticket,request));
    }else if(test==31){
        for(int p=0;p<2;p++){
            MLVDeactivationState r={9,MLVDeactivationQueryingAfter,p};
            assert(!mlv_deactivation_apply(&r,9,MLVDeactivationFinalPreferencesAbsent));
            assert(mlv_deactivation_apply(&r,9,MLVDeactivationVerifiedAbsent));
            for(int e=0;e<MLVDeactivationEventCount;e++){
                if(e==MLVDeactivationFinalPreferencesAbsent||e==MLVDeactivationError)continue;
                assert(!mlv_deactivation_apply(&r,9,e));
                assert(r.stage==MLVDeactivationCheckingFinalPreferences && !mlv_deactivation_observed(&r));
            }
            assert(mlv_deactivation_apply(&r,9,MLVDeactivationError));
            assert(r.stage==MLVDeactivationReconcile && !mlv_deactivation_observed(&r));
            assert(!mlv_deactivation_apply(&r,9,MLVDeactivationFinalPreferencesAbsent));
        }
    }else assert(0);
    return 0;
}
'''
class ActivationState(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);root=Path(cls.temp.name)
        harness=root/'harness.c';harness.write_text(HARNESS);cls.executable=root/'activation-tests'
        source=HERE.parent/'packaging/macos'
        cls.env={'PATH':'/usr/bin:/bin','HOME':str(root),'TMPDIR':str(root),'LD_LIBRARY_PATH':'/clang/usr/lib/llvm-19/lib:/clang/usr/lib/aarch64-linux-gnu'}
        result=subprocess.run(['/clang/usr/lib/llvm-19/bin/clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fsanitize-trap=all','-I'+str(source),str(harness),str(source/'activation-state.c'),str(source/'deactivation-state.c'),str(source/'network-lifecycle.c'),str(source/'network-client.c'),'-o',str(cls.executable)],capture_output=True,timeout=30,env=cls.env)
        if result.returncode:raise AssertionError(result.stderr.decode('utf8',errors='replace'))
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def run_case(self,case):
        result=subprocess.run([str(self.executable),str(case)],capture_output=True,timeout=5,env=self.env)
        self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
    def test_approval_save_reload_and_connection_are_separate(self):self.run_case(0)
    def test_reboot_cannot_become_ready_in_the_same_process(self):self.run_case(1)
    def test_stale_callbacks_and_uncertain_operations_cannot_restart(self):self.run_case(2)
    def test_null_unknown_generations_and_overflow_fail_closed(self):self.run_case(3)
    def test_numeric_versions_reject_noncanonical_and_hostile_input(self):self.run_case(4)
    def test_errors_after_any_os_side_effect_require_reconciliation(self):self.run_case(5)
    def test_existing_configuration_needs_no_save(self):self.run_case(6)
    def test_only_terminal_retryable_stages_accept_an_operation(self):self.run_case(7)
    def test_disconnecting_does_not_unlock_an_unobserved_start(self):self.run_case(8)
    def test_retirement_checks_stop_preferences_and_final_properties_in_order(self):self.run_case(9)
    def test_absent_provider_and_manager_still_require_final_properties(self):self.run_case(10)
    def test_present_provider_without_manager_requires_deactivation(self):self.run_case(11)
    def test_orphaned_manager_is_removed_even_without_provider(self):self.run_case(12)
    def test_retirement_reboot_cannot_claim_absence(self):self.run_case(13)
    def test_retirement_errors_after_validation_require_reconciliation(self):self.run_case(14)
    def test_retirement_stale_unknown_and_malformed_states_fail_closed(self):self.run_case(15)
    def test_lifecycle_serializes_activation_and_retirement(self):self.run_case(16)
    def test_lifecycle_quarantine_and_overflow_cannot_be_reset(self):self.run_case(17)
    def test_final_property_and_preference_checks_are_ordered(self):self.run_case(18)
    def test_retirement_requires_a_distinct_final_preferences_result(self):self.run_case(31)
    def test_only_valid_removed_state_can_report_observed_retirement(self):self.run_case(29)
    def test_observed_retirement_request_ack_is_exact_and_non_authorizing(self):self.run_case(30)
    def test_root_request_uses_uuid_network_words_and_closed_actions(self):self.run_case(19)
    def test_root_replies_bind_ticket_operation_and_outcome(self):self.run_case(20)
    def test_private_grant_envelope_rejects_wrong_rights_and_trailer(self):self.run_case(21)
    def test_final_response_requires_88_byte_message_and_kernel_audit(self):self.run_case(22)
    def test_observational_root_outcomes_never_permit_mutations(self):self.run_case(23)
    def test_root_reply_refuses_invalid_uuid_ttl_expiry_and_fields(self):self.run_case(24)
    def test_root_permission_intersects_three_clocks_and_expiry(self):self.run_case(25)
    def test_root_clock_reversal_and_invalid_samples_are_refused(self):self.run_case(26)
    def test_fresh_validate_does_not_rearm_old_approval_response(self):self.run_case(27)
    def test_retirement_permission_has_a_bounded_local_exchange_window(self):self.run_case(28)
if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ActivationState);names=[t._testMethodName for t in suite]
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('ACTIVATION_STATE_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
