//! Compiled protocol requirements, never caller-supplied decoder programs.
use super::{inspection::{self,JsonRoute,Error},custody::{Request,Context},policy::{digest,VerifiedInputs}};

use std::{collections::BTreeMap,time::Instant};

pub(super) const NATIVE_REVIEW_PROFILE:&[u8]=b"native-review-v1; final complete unit; same OS principal, original session, authority and deadlines; private signed per-user UI; approval never implies upstream delivery";

#[derive(Clone,Copy)]
pub(super) struct CompiledCodec{
    pub(super) id:&'static str,pub(super) revision:u32,pub(super) provider:&'static str,
    pub(super) host:&'static str,pub(super) model:fn(&Request)->Option<String>,
    pub(super) descriptor:&'static [u8],pub(super) capture_descriptor:Option<&'static [u8]>,pub(super) review_descriptor:Option<&'static [u8]>,pub(super) route:fn(&str,&str)->Result<JsonRoute,Error>,
}
impl CompiledCodec{
    // The owned request is returned only after its outgoing model is authorized.
    // This grants no send authority: the complete codec and DLP still run next.
    pub(super) fn authorize_model(&self,inputs:&super::policy::VerifiedInputs,tool:&str,request:Request)->Result<(Request,String),Error>{
        let model=(self.model)(&request).ok_or(Error::Route)?;
        if !super::edition_inspection_model_allows(inputs,tool,&model){return Err(Error::Policy);}
        Ok((request,model))
    }

    /// Body access is authorized before TLS by the routing adapter. This second
    /// check never treats a DLP opt-out as a waiver of service/model controls.
    /// Capture callbacks remain provisional and must never persist directly.
    pub(super) fn inspect_native_json<T>(&self,inputs:&VerifiedInputs,request:Request,context:&Context,facts:BTreeMap<String,String>,deadline:Instant,
        capture:impl FnOnce(&[u8])->T)->Result<(inspection::Inspection,T),Error>{
        self.inspect_native_json_with_review(inputs,request,context,facts,deadline,false,capture)
    }

    pub(super) fn supports_native_review(&self)->bool{self.review_descriptor==Some(NATIVE_REVIEW_PROFILE)}

    /// Readiness is supplied by the installed runtime, never by request facts.
    /// A separate signed codec profile must opt in before it can affect DLP.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn inspect_native_json_with_review<T>(&self,inputs:&VerifiedInputs,request:Request,context:&Context,facts:BTreeMap<String,String>,deadline:Instant,
        review_ready:bool,capture:impl FnOnce(&[u8])->T)->Result<(inspection::Inspection,T),Error>{
        if review_ready&&!self.supports_native_review(){return Err(Error::Policy);}
        if review_ready&&inputs.policy().config["dlp_native_review_catalog_revision"].as_u64()!=Some(inputs.catalog().header.revision){return Err(Error::Policy);}
        let policy:inspection::dlp::Policy=serde_json::from_value(inputs.policy().config["dlp"].clone()).map_err(|_|Error::Policy)?;
        inspection::dlp::validate(&policy).map_err(|_|Error::Policy)?;
        if policy.domain!=inspection::dlp::Domain::Endpoint{return Err(Error::Policy);}
        let tool=facts.get("tool").ok_or(Error::Policy)?;
        let inspect=policy.inspection&&policy.native_inspection;
        let permitted_capture=self.capture_descriptor.is_some()&&super::edition_native_capture_tools(inputs).map_err(|_|Error::Policy)?.contains(tool);
        if !inspect&&!permitted_capture{return Err(Error::InspectionDisabled);}
        if super::edition_native_service_blocks(inputs).map_err(|_|Error::Policy)?.contains(tool){return Err(Error::Policy);}
        let(request,model)=self.authorize_model(inputs,tool,request)?;
        if facts.get("model")!=Some(&model)||facts.get("channel").map(String::as_str)!=Some("native")||facts.get("provider").map(String::as_str)!=Some(self.provider){return Err(Error::Route);}
        let route=(self.route)(self.host,&model)?;
        if inspect{
            let snapshot=if review_ready{inspection::Snapshot::new_native_review(context.clone(),policy,facts)?}
                else{inspection::Snapshot::new_native(context.clone(),policy,facts)?};
            inspection::inspect_json_with_body(request,&snapshot,&route,deadline,capture)
        }else{
            inspection::admit_json_for_capture(request,context,&route,deadline,capture)
        }
    }

    pub(super) fn digest(&self)->[u8;32]{
        let request=digest(b"milvago.proxy.compiled-codec.v1",&[
            self.id.as_bytes(),&self.revision.to_be_bytes(),self.provider.as_bytes(),self.host.as_bytes(),self.descriptor,
        ]);
        let captured=match self.capture_descriptor{
            None=>request,
            Some(profile)=>digest(b"milvago.proxy.compiled-codec.capture.v1",&[&request,profile]),
        };
        match self.review_descriptor{None=>captured,Some(profile)=>digest(b"milvago.proxy.compiled-codec.review.v1",&[&captured,profile])}
    }
}


#[cfg(test)]mod tests{
    use super::*;use std::sync::atomic::{AtomicUsize,Ordering};
    static READERS:AtomicUsize=AtomicUsize::new(0);
    fn model(_: &Request)->Option<String>{READERS.fetch_add(1,Ordering::SeqCst);Some("synthetic-v1".into())}
    fn route(_: &str,_:&str)->Result<JsonRoute,Error>{READERS.fetch_add(1,Ordering::SeqCst);Err(Error::Route)}
    #[test]fn proxy_routing_body_permission_refuses_before_model_schema_or_capture_callbacks(){
        let inputs=super::super::routing_scope::tests::installed(|policy,_|{
            policy["config"]["dlp"]["inspection"]=serde_json::json!(false);policy["config"]["dlp"]["native_inspection"]=serde_json::json!(false);
            policy["config"]["collection"]=serde_json::json!({"enabled":false,"store_content":false});
        });
        let codec=CompiledCodec{id:"synthetic-v1",revision:1,provider:"synthetic",host:"ai.example.invalid",model,route,descriptor:b"synthetic",capture_descriptor:Some(b"synthetic"),review_descriptor:None};
        let request=Request::parse(&super::super::custody::Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",
            b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 2\r\n\r\n{}".to_vec()).unwrap();
        let facts=BTreeMap::from([("channel".into(),"native".into()),("tool".into(),"native-test".into()),("provider".into(),"synthetic".into()),("model".into(),"synthetic-v1".into())]);
        let context=Context::new([1;32],[2;32],[3;32],"uid:1000".into(),[4;32],[5;32],1,1).unwrap();READERS.store(0,Ordering::SeqCst);
        let result=codec.inspect_native_json(inputs.verified(),request,&context,facts,Instant::now()+std::time::Duration::from_secs(2),|_|{READERS.fetch_add(1,Ordering::SeqCst);});
        assert!(matches!(result,Err(Error::InspectionDisabled)));assert_eq!(READERS.load(Ordering::SeqCst),0);
    }
    #[test]fn proxy_review_codec_preserves_legacy_digests_and_separates_the_review_profile(){
        let mut codec=CompiledCodec{id:"synthetic-v1",revision:1,provider:"synthetic",host:"ai.example.invalid",model,route,
            descriptor:b"synthetic",capture_descriptor:None,review_descriptor:None};
        let original=codec.digest();
        assert_eq!(original,[0x17,0x27,0x4a,0x23,0xb1,0x39,0x2c,0x0c,0xd8,0x61,0x7c,0x49,0x5d,0x3a,0xa6,0xd9,0x05,0xa9,0x1b,0x23,0xc9,0xee,0xe9,0x15,0x9f,0x33,0x3a,0x6e,0xaf,0xc1,0xb6,0x64]);
        assert!(!codec.supports_native_review());codec.capture_descriptor=Some(b"capture");
        let captured=codec.digest();
        assert_eq!(captured,[0x3e,0x93,0xda,0x87,0xd3,0xdc,0x41,0x09,0xf1,0xcc,0x27,0x6f,0xdf,0x4c,0x27,0xb7,0xf0,0x56,0x75,0xff,0x62,0x51,0x8b,0x9d,0x98,0x31,0xf8,0x47,0xcd,0x71,0xd2,0x84]);
        codec.review_descriptor=Some(NATIVE_REVIEW_PROFILE);let reviewed=codec.digest();
        assert!(codec.supports_native_review());assert_ne!(reviewed,captured);assert_ne!(reviewed,original);
        codec.review_descriptor=Some(b"foreign protocol");assert!(!codec.supports_native_review());assert_ne!(codec.digest(),reviewed);
    }
    #[test]fn proxy_review_codec_readiness_alone_cannot_select_native_confirmation(){
        let inputs=super::super::routing_scope::tests::installed(|_,_|{});
        let codec=CompiledCodec{id:"synthetic-v1",revision:1,provider:"synthetic",host:"ai.example.invalid",model,route,
            descriptor:b"synthetic",capture_descriptor:None,review_descriptor:None};
        let request=Request::parse(&super::super::custody::Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",
            b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 2\r\n\r\n{}".to_vec()).unwrap();
        let context=Context::new([1;32],[2;32],[3;32],"uid:1000".into(),[4;32],[5;32],1,1).unwrap();
        let result=codec.inspect_native_json_with_review(inputs.verified(),request,&context,BTreeMap::new(),Instant::now()+std::time::Duration::from_secs(2),true,|_|());
        assert!(matches!(result,Err(Error::Policy)));
    }
    #[test]fn proxy_review_codec_refuses_missing_malformed_or_different_catalogue_revision(){
        for revision in [serde_json::Value::Null,serde_json::json!(0),serde_json::json!(2),serde_json::json!(4),serde_json::json!(-1),serde_json::json!("3"),serde_json::json!({"image":"synthetic"})]{
            let inputs=super::super::routing_scope::tests::installed(|policy,_|{policy["config"]["dlp_native_review_catalog_revision"]=revision;});
            let codec=CompiledCodec{id:"synthetic-review-v1",revision:1,provider:"synthetic",host:"ai.example.invalid",model,route,
                descriptor:b"synthetic",capture_descriptor:None,review_descriptor:Some(NATIVE_REVIEW_PROFILE)};
            let request=Request::parse(&super::super::custody::Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",
                b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 2\r\n\r\n{}".to_vec()).unwrap();
            let context=Context::new([1;32],[2;32],[3;32],"uid:1000".into(),[4;32],[5;32],1,1).unwrap();
            let result=codec.inspect_native_json_with_review(inputs.verified(),request,&context,BTreeMap::new(),Instant::now()+std::time::Duration::from_secs(2),true,|_|panic!("stale catalogue reached content callback"));
            assert!(matches!(result,Err(Error::Policy)));
        }
    }

}
