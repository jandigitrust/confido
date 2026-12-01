//! Native stage ABI. Handles index invocation-owned sessions, never active policy.
//! All output allocations belong to Rust until confido_stage_free. Panics are
//! contained; callers must supply valid readable/writable pointer ranges.
use confido::{staged::Session, VerificationError, VerificationErrorKind as Kind};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
type Sessions = Mutex<HashMap<u64, Arc<Mutex<Session>>>>;
static SESSIONS: OnceLock<Sessions> = OnceLock::new();
static NEXT: AtomicU64 = AtomicU64::new(1);
fn internal() -> VerificationError {
    VerificationError::new(Kind::Internal)
}
fn sessions() -> &'static Sessions {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn code(error: VerificationError) -> u32 {
    match error.kind() {
        Kind::InvalidInput => 1,
        Kind::InvalidPolicy => 2,
        Kind::InvalidContext => 3,
        Kind::UnsupportedProfile => 4,
        Kind::UnsupportedVersion => 5,
        Kind::ResourceLimit => 6,
        _ => 7,
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchors {
    chain: String,
    vcek: String,
    policy: String,
}
fn dispatch(handle: u64, op: u32, input: &[u8]) -> Result<Vec<u8>, VerificationError> {
    if op == 1 {
        let session = Session::new(input)?;
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| internal())?;
        sessions()
            .lock()
            .map_err(|_| internal())?
            .insert(id, Arc::new(Mutex::new(session)));
        return Ok(id.to_string().into_bytes());
    }
    if op == 8 {
        confido::PreparedVerifier::from_json(input)?;
        return Ok(vec![]);
    }
    if op == 7 {
        return sessions()
            .lock()
            .map_err(|_| internal())?
            .remove(&handle)
            .map(|_| vec![])
            .ok_or_else(internal);
    }
    let session = sessions()
        .lock()
        .map_err(|_| internal())?
        .get(&handle)
        .cloned()
        .ok_or_else(internal)?;
    let mut session = session.lock().map_err(|_| internal())?;
    match op {
        2 => serde_json::to_vec(&session.extract()?).map_err(|_| internal()),
        3 => {
            let selected: Anchors = serde_json::from_slice(input).map_err(|_| internal())?;
            let decode = |s: &str| base64::decode(s).map_err(|_| internal());
            session.platform_integrity(
                &decode(&selected.chain)?,
                &decode(&selected.vcek)?,
                &decode(&selected.policy)?,
            )?;
            Ok(vec![])
        }
        4 => {
            session.platform_policy()?;
            Ok(vec![])
        }
        5 => {
            session.quote_integrity()?;
            Ok(vec![])
        }
        6 => session.appraise(input),
        _ => Err(internal()),
    }
}
/// ABI v1. Input <=16 MiB, output <=16 MiB. On failure output is null/zero;
/// integer categories 1..7 correspond to the documented invocation categories.
/// Calls on different handles may execute concurrently. Release exactly once.
///
/// # Safety
/// Non-null input spans must remain readable, and output slots writable, for
/// the complete call. Invalid foreign addresses cannot be caught as panics.
#[no_mangle]
pub unsafe extern "C" fn confido_stage_call(
    handle: u64,
    op: u32,
    input: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> u32 {
    if out.is_null() || out_len.is_null() {
        return 7;
    }
    *out = std::ptr::null_mut();
    *out_len = 0;
    if len > confido::MAX_BUNDLE {
        return 6;
    }
    if input.is_null() && len != 0 {
        return 7;
    }
    let input = if len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(input, len)
    };
    match std::panic::catch_unwind(|| dispatch(handle, op, input)) {
        Ok(Ok(bytes)) if bytes.len() <= confido::MAX_BUNDLE => {
            let mut bytes = bytes.into_boxed_slice();
            *out_len = bytes.len();
            *out = bytes.as_mut_ptr();
            std::mem::forget(bytes);
            0
        }
        Ok(Err(error)) => code(error),
        _ => 7,
    }
}
/// Free only a non-null allocation returned successfully by confido_stage_call,
/// with its exact original length. No alias may be accessed after this call.
///
/// # Safety
/// The pointer/length must describe a still-owned Rust output allocation;
/// foreign pointers, double frees and aliases used after release are invalid.
#[no_mangle]
pub unsafe extern "C" fn confido_stage_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)))
    }
}
