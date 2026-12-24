//! Bounded body assembly only. Callers own framing admission, IO deadlines,
//! provisional buffers and their erasure; this grants no transmission authority.
use std::io::{self, Read};

pub const MAX_FIXED_BODY_BYTES: usize = 8 * 1024 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixedBodyError { TooLarge, Incomplete, Io(io::ErrorKind) }

pub(crate) fn exact(reader: &mut impl Read, mut output: &mut [u8]) -> Result<(), FixedBodyError> {
    let mut interruptions = 0;
    while !output.is_empty() {
        match reader.read(output) {
            Ok(0) => return Err(FixedBodyError::Incomplete),
            Ok(count) if count <= output.len() => { output = &mut output[count..]; interruptions = 0; }
            Ok(_) => return Err(FixedBodyError::Io(io::ErrorKind::InvalidData)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted && interruptions < 1023 => interruptions += 1,
            Err(error) => return Err(FixedBodyError::Io(error.kind())),
        }
    }
    Ok(())
}


/// Fill exactly the caller-provided slice, up to 8 MiB, without consuming any
/// following bytes. An empty output performs no read. A physical EOF is distinct
/// from a transport's explicit UnexpectedEof error. Consecutive EINTRs are capped
/// at 1024 and reset only after positive progress. Errors return no complete body.
/// The caller must enforce an absolute IO deadline and erase provisional output
/// as required; this helper cannot interrupt a blocking Read or authenticate a head.
pub fn read_fixed_body(reader: &mut impl Read, output: &mut [u8]) -> Result<(), FixedBodyError> {
    if output.len() > MAX_FIXED_BODY_BYTES { return Err(FixedBodyError::TooLarge); }
    exact(reader, output)
}
