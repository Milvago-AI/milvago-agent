//! Decoded byte streaming only; no HTTP framing, retention consent or custody.
use std::{io::{self, Read, Write}, time::Instant};
use crate::ResponseObserver;

pub const MAX_STREAM_SCRATCH_BYTES: usize = 64 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError { Expired, Read(io::ErrorKind), Write(io::ErrorKind), Flush(io::ErrorKind), TooLarge, Stopped, Scratch }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamFailure { pub kind: StreamError, pub read: u64, pub written: u64 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamReport { pub read: u64, pub written: u64 }

/// Write one slice with exact accepted-byte accounting, including late errors.
/// The adapter must set a blocking writer's IO timeout no later than deadline.
/// Empty slices have no effect. Accepted bytes cannot be recalled or retried.
pub fn write_stream_chunk(writer: &mut impl Write, bytes: &[u8], deadline: Instant) -> Result<usize, StreamFailure> {
    if u64::try_from(bytes.len()).is_err() { return Err(StreamFailure { kind: StreamError::TooLarge, read: 0, written: 0 }); }
    let mut written = 0; let mut interruptions = 0;
    let result = (|| {
        while written < bytes.len() {
            if Instant::now() >= deadline || interruptions == 1024 { return Err(StreamError::Expired); }
            match writer.write(&bytes[written..]) {
                Ok(0) => return Err(StreamError::Write(io::ErrorKind::WriteZero)),
                Ok(count) if count <= bytes.len() - written => { written += count; interruptions = 0; }
                Ok(_) => return Err(StreamError::Write(io::ErrorKind::InvalidData)),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => interruptions += 1,
                Err(error) => return Err(StreamError::Write(error.kind())),
            }
            if Instant::now() >= deadline { return Err(StreamError::Expired); }
        }
        Ok(written)
    })();
    result.map_err(|kind| StreamFailure { kind, read: 0, written: written as u64 })
}

pub fn flush_stream(writer: &mut impl Write, deadline: Instant) -> Result<(), StreamError> {
    for _ in 0..1024 {
        if Instant::now() >= deadline { return Err(StreamError::Expired); }
        match writer.flush() {
            Ok(()) => return if Instant::now() < deadline { Ok(()) } else { Err(StreamError::Expired) },
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(StreamError::Flush(error.kind())),
        }
    }
    Err(StreamError::Expired)
}

fn checkpoint(deadline: Instant, current: &mut impl FnMut() -> bool) -> Result<(), StreamError> {
    if Instant::now() >= deadline { return Err(StreamError::Expired); }
    if !current() { return Err(StreamError::Stopped); }
    if Instant::now() >= deadline { return Err(StreamError::Expired); }
    Ok(())
}

/// Relay an already-decoded body until EOF and successful flush. `limit=None`
/// explicitly means no byte cap; the absolute deadline and bounded scratch still
/// apply. Each adapter owns its profile and blocking IO timeouts. This is never
/// raw HTTP framing and does not authorize reading, retention or transmission.
///
/// Scratch is caller-owned (1..=64 KiB) and may retain provisional bytes on error.
/// The caller initializes/authorizes the observer before entry; no begin metadata
/// is invented here. Body callbacks are provisional; every returned error calls
/// discard. Counts are accepted body bytes, excluding any previously sent head.
/// Reaching a byte cap still requires EOF; at most one excess byte is probed and
/// never transmitted. A completed report is not proof of client consumption.
#[allow(clippy::too_many_arguments)]
pub fn relay_decoded_body(reader: &mut impl Read, writer: &mut impl Write, scratch: &mut [u8], deadline: Instant,
    limit: Option<usize>, mut current: impl FnMut() -> bool, observer: &mut dyn ResponseObserver) -> Result<StreamReport, StreamFailure> {
    relay_with_counts(reader, writer, scratch, deadline, limit, &mut current, observer, 0, 0)
}

#[allow(clippy::too_many_arguments)]
fn relay_with_counts(reader: &mut impl Read, writer: &mut impl Write, scratch: &mut [u8], deadline: Instant,
    limit: Option<usize>, mut current: impl FnMut() -> bool, observer: &mut dyn ResponseObserver,
    mut read: u64, mut written: u64) -> Result<StreamReport, StreamFailure> {
    let result = (|| {
        if scratch.is_empty() || scratch.len() > MAX_STREAM_SCRATCH_BYTES { return Err(StreamError::Scratch); }
        loop {
            checkpoint(deadline, &mut current)?;
            let margin = (u64::MAX - read).min(scratch.len() as u64);
            if margin == 0 { return Err(StreamError::TooLarge); }
            let available = limit.map_or(margin, |limit| u64::try_from(limit).unwrap_or(u64::MAX).saturating_sub(read).saturating_add(1).min(margin)) as usize;
            let mut interruptions = 0;
            let count = loop {
                checkpoint(deadline, &mut current)?;
                match reader.read(&mut scratch[..available]) {
                    Ok(count) if count <= available => break count,
                    Ok(_) => return Err(StreamError::Read(io::ErrorKind::InvalidData)),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted && interruptions < 1023 => interruptions += 1,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(StreamError::Expired),
                    Err(error) => return Err(StreamError::Read(error.kind())),
                }
            };
            read += count as u64; // The read slice was bounded by the counter margin before IO.
            checkpoint(deadline, &mut current)?;
            if count == 0 { break; }
            if limit.is_some_and(|limit| read > u64::try_from(limit).unwrap_or(u64::MAX)) { return Err(StreamError::TooLarge); }
            if count as u64 > u64::MAX - written { return Err(StreamError::TooLarge); }
            match write_stream_chunk(writer, &scratch[..count], deadline) {
                Ok(count) => written += count as u64,
                Err(failure) => { written += failure.written; return Err(failure.kind); }
            }
            checkpoint(deadline, &mut current)?;
            observer.body(&scratch[..count]);
        }
        checkpoint(deadline, &mut current)?;
        flush_stream(writer, deadline)?;
        checkpoint(deadline, &mut current)?;
        Ok(StreamReport { read, written })
    })();
    result.map_err(|kind| { observer.discard(); StreamFailure { kind, read, written } })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decoded_counter_margin_stops_before_uncountable_io() {
        struct Source { calls: usize }
        impl Read for Source {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.calls += 1; assert_eq!(self.calls, 1); assert_eq!(output.len(), 1);
                output[0] = b'x'; Ok(1)
            }
        }
        struct Observer(usize);
        impl ResponseObserver for Observer {
            fn begin(&mut self, _: crate::ResponseMetadata) {}
            fn body(&mut self, bytes: &[u8]) { assert_eq!(bytes, b"x"); }
            fn discard(&mut self) { self.0 += 1; }
        }
        let mut source = Source { calls: 0 }; let mut output = Vec::new(); let mut observer = Observer(0);
        let failure = relay_with_counts(&mut source, &mut output, &mut [0; 4], Instant::now() + std::time::Duration::from_secs(5), None, || true,
            &mut observer, u64::MAX - 1, u64::MAX - 1).unwrap_err();
        assert_eq!(failure, StreamFailure { kind: StreamError::TooLarge, read: u64::MAX, written: u64::MAX });
        assert_eq!(source.calls, 1); assert_eq!(output, b"x"); assert_eq!(observer.0, 1);
    }
}
