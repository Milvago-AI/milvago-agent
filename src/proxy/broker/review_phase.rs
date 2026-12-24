//! A failed optional startup must not stop existing non-review flows. Once
//! armed, however, every shutdown invalidates the authority exactly once.
use std::sync::atomic::{AtomicU8,Ordering};
const BOOTING:u8=0;
const READY:u8=1;
const STOPPED:u8=2;
pub(super) struct Phase(AtomicU8);
impl Phase{
    pub(super) fn new()->Self{Self(AtomicU8::new(BOOTING))}
    pub(super) fn live(&self)->bool{self.0.load(Ordering::Acquire)!=STOPPED}
    pub(super) fn ready(&self)->bool{self.0.load(Ordering::Acquire)==READY}
    pub(super) fn arm(&self)->bool{self.0.compare_exchange(BOOTING,READY,Ordering::AcqRel,Ordering::Acquire).is_ok()}
    pub(super) fn stop(&self)->bool{self.0.swap(STOPPED,Ordering::AcqRel)==READY}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn proxy_review_phase_failed_startup_does_not_invalidate_existing_flows(){
        let phase=Phase::new();assert!(phase.live());assert!(!phase.ready());assert!(!phase.stop());
        assert!(!phase.arm());assert!(!phase.ready());assert!(!phase.live());assert!(!phase.stop());
    }
    #[test]
    fn proxy_review_phase_armed_shutdown_invalidates_once_and_never_restarts(){
        let phase=Phase::new();assert!(phase.arm());assert!(phase.ready());assert!(!phase.arm());
        assert!(phase.stop());assert!(!phase.stop());assert!(!phase.live());assert!(!phase.arm());
    }
    #[test]
    fn proxy_review_phase_shutdown_racing_arm_never_leaves_a_ready_service(){
        for _ in 0..32{
            let phase=std::sync::Arc::new(Phase::new());let worker=phase.clone();
            let armed=std::thread::spawn(move||worker.arm());let invalidate=phase.stop();let armed=armed.join().unwrap();
            assert_eq!(invalidate,armed);assert!(!phase.ready());assert!(!phase.arm());
        }
    }
}
