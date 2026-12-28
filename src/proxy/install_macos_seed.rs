//! A fresh service identity is a positive projection, never a copy of root State.
use super::{Source,PrivateState,refused};
use crate::{Result,State};
use aes_gcm::{Aes256Gcm,aead::{Aead,KeyInit,Payload}};
use zeroize::Zeroizing;

pub(super) fn prepare(source:&Source)->Result<(Zeroizing<Vec<u8>>,Zeroizing<Vec<u8>>)>{
    source.check()?;
    let seed=project(source.current_state(),&source.machine)?;
    let plain=Zeroizing::new(serde_json::to_vec(&seed.0)?);
    if plain.len()>crate::STATE_LIMIT-64{return Err(refused());}
    let mut key=Zeroizing::new(vec![0u8;32]);crate::fill_random(&mut key);
    if key.as_slice()==source.key_record.bytes(){return Err(refused());}
    let mut nonce=[0u8;12];crate::fill_random(&mut nonce);
    let cipher=Aes256Gcm::new_from_slice(&key).map_err(|_|refused())?;
    let encrypted=cipher.encrypt((&nonce).try_into().map_err(|_|refused())?,Payload{msg:&plain,aad:crate::AAD}).map_err(|_|refused())?;
    let mut data=Zeroizing::new(Vec::with_capacity(13+encrypted.len()));
    data.push(1);data.extend_from_slice(&nonce);data.extend_from_slice(&encrypted);
    source.check()?;Ok((key,data))
}

pub(super) fn project(original:&State,machine:&str)->Result<PrivateState>{
    let seed=PrivateState(State{
        #[cfg(feature="hybrid-channel")]
        hybrid:if original.hybrid.is_some(){Some(crate::hybrid::retained::service_identity(original)?)}else{None},
        server_url:original.server_url.clone(),public_key:original.public_key.clone(),
        device_id:original.device_id.clone(),credential:original.credential.clone(),
        update_public_key:original.update_public_key.clone(),
        authorization_generation:original.authorization_generation,
        max_revision:original.max_revision,
        shadow_revision:original.shadow_revision,shadow_policy:original.shadow_policy.clone(),
        detection:crate::detection::Cache{revision:original.detection.revision,
            content_hash:original.detection.content_hash.clone(),envelope:original.detection.envelope.clone(),..Default::default()},
        machine:Some(crate::bootstrap::MachineBinding{fingerprint:machine.to_owned(),host:String::new(),label:String::new(),provision:None}),
        ..Default::default()
    });
    super::super::documents(&seed.0,&seed.0.public_key,milvago_browser_agent::Timestamp::now())?;
    Ok(seed)
}
