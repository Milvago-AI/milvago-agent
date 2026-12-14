//! Protected, bounded offer fences. These contain capture identities, never payload fingerprints.
use crate::{Result,State,shadow::{ShadowEvent,ShadowCompletion}};
use std::collections::BTreeSet;
use uuid::Uuid;

pub type Capture=(Uuid,Option<u8>,Option<Uuid>);
pub(crate) const MAX_METADATA_BYTES:usize=8*1024*1024;

pub(crate) fn capture(event:&ShadowEvent)->Capture {
    (event.id,event.delivery_format,if event.delivery_format==Some(2){event.delivery_intent}else{None})
}
pub(crate) fn completion_capture(completion:&ShadowCompletion)->Capture {
    (completion.id,completion.delivery_format,completion.delivery_intent)
}
pub(crate) fn validate(state:&State)->Result<()> {
    if let Some(offered)=&state.shadow_offered {
        if offered.len()>crate::config::MAX_QUEUE_EVENTS || crate::shadow::serialized_size(offered)?>MAX_METADATA_BYTES {
            return Err("offer metadata limit reached".into());
        }
    }
    Ok(())
}
pub(crate) fn prune(state:&mut State)->bool {
    let Some(offered)=state.shadow_offered.as_mut() else{return false};
    if offered.is_empty(){return false;}
    let retained:BTreeSet<_>=state.shadow_queue.iter().map(capture).collect();
    let before=offered.len();offered.retain(|key|retained.contains(key));before!=offered.len()
}
pub(crate) fn restore(state:&mut State)->Result<()> {
    if state.shadow_offered.is_none() {
        // An inherited row may have reached the server before its old process crashed.
        // A missing local ACK must never reopen it for in-place enrichment.
        let inherited:BTreeSet<_>=state.shadow_queue.iter().map(capture).collect();
        if inherited.len()>crate::config::MAX_QUEUE_EVENTS {return Err("inherited offer limit reached".into());}
        state.shadow_offered=Some(inherited);
    } else {prune(state);}
    validate(state)
}
pub(crate) fn reserve(state:&mut State)->Result<()> {
    restore(state)?;
    let candidates:Vec<_>=state.shadow_queue.iter().take(100).map(capture).collect();
    let offered=state.shadow_offered.as_mut().ok_or("offer tracking absent")?;
    // Privacy narrowing can shrink a body between reservation and serialization.
    // Fence its whole candidate window, not only the first 120 KiB projection.
    offered.extend(candidates);validate(state)
}
pub(crate) fn was_offered(state:&State,event:&ShadowEvent)->bool {
    state.shadow_offered.as_ref().is_none_or(|offered|offered.contains(&capture(event)))
}
