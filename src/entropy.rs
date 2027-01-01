//! Human-readable entropy encoding and decoding.
//!
//! Wraps `rnp_entropy_encode_human_readable`,
//! `rnp_entropy_decode_human_readable`, and
//! `rnp_entropy_encoding_validate` (librnp 0.19.0). The encoding represents
//! random entropy as transcribable characters, either in a structured form
//! (groups, optional group ids and checksum) or as a flat passphrase.
//!
//! [`EntropyEncodingParams`] mirrors `rnp_entropy_encoding_params_t`; the
//! defaults of both match librnp (hex alphabet, 256 bits, groups of four
//! characters, 16-bit checksum, space separator).

use crate::context::Context;
use crate::error::{self, Result, check};
use crate::ffi;
use crate::ffi_safe::cstr_to_optional_string;
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

/// Parameters for human-readable entropy encoding and decoding.
///
/// A default instance is equivalent to passing `NULL` for the C params.
/// Build it with the chained setters:
///
/// ```
/// use rnp::EntropyEncodingParams;
/// let params = EntropyEncodingParams::new()
///     .alphabet("0123456789HKNPWX")
///     .entropy_bits(256)
///     .group_size(4);
/// ```
#[derive(Clone, Debug, Default)]
pub struct EntropyEncodingParams {
    pub(crate) alphabet: Option<String>,
    pub(crate) entropy_bits: usize,
    pub(crate) group_size: usize,
    pub(crate) disable_group_ids: bool,
    pub(crate) disable_checksum: bool,
    pub(crate) checksum_bits: usize,
    pub(crate) checksum_id: Option<char>,
    pub(crate) separator: Option<String>,
}

impl EntropyEncodingParams {
    pub fn new() -> Self {
        Self::default()
    }

    /// Character alphabet for the entropy. Must be a power of two in length
    /// and at most 256 unique characters. `None` selects `"0123456789ABCDEF"`.
    pub fn alphabet(mut self, alphabet: impl Into<String>) -> Self {
        self.alphabet = Some(alphabet.into());
        self
    }

    /// Number of entropy bits to encode. `0` selects the 256-bit default.
    pub fn entropy_bits(mut self, bits: usize) -> Self {
        self.entropy_bits = bits;
        self
    }

    /// Number of entropy characters per data group. `0` selects the
    /// four-character default.
    pub fn group_size(mut self, size: usize) -> Self {
        self.group_size = size;
        self
    }

    /// Omit group identifiers from the structured form.
    pub fn disable_group_ids(mut self, disable: bool) -> Self {
        self.disable_group_ids = disable;
        self
    }

    /// Omit the checksum line from the structured form.
    pub fn disable_checksum(mut self, disable: bool) -> Self {
        self.disable_checksum = disable;
        self
    }

    /// Number of bits in the checksum. `0` selects the 16-bit default.
    pub fn checksum_bits(mut self, bits: usize) -> Self {
        self.checksum_bits = bits;
        self
    }

    /// Identifier character for the checksum line. Must not be in the
    /// alphabet. `None` lets librnp pick the first printable ASCII character
    /// not in the alphabet.
    pub fn checksum_id(mut self, id: char) -> Self {
        self.checksum_id = Some(id);
        self
    }

    /// Separator between groups in the structured form. `None` selects a
    /// single space.
    pub fn separator(mut self, separator: impl Into<String>) -> Self {
        self.separator = Some(separator.into());
        self
    }
}

/// Freshly generated entropy, returned in both human-readable forms by
/// [`encode_human_readable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedEntropy {
    /// Structured form with groups, identifiers, and checksum, for display.
    pub structured: String,
    /// Flat form (entropy characters concatenated, no structure), suitable
    /// for use as a passphrase.
    pub flat: String,
}

/// Hold the C strings alive while the C params struct points into them.
struct KeepAlive {
    _alphabet: Option<CString>,
    _separator: Option<CString>,
}

fn build_params(
    params: &EntropyEncodingParams,
) -> Result<(KeepAlive, ffi::rnp_entropy_encoding_params_t)> {
    let alphabet = params
        .alphabet
        .as_ref()
        .map(|s| CString::new(s.as_str()).map_err(|_| error::Error::NulByte))
        .transpose()?;
    let separator = params
        .separator
        .as_ref()
        .map(|s| CString::new(s.as_str()).map_err(|_| error::Error::NulByte))
        .transpose()?;
    let checksum_id = match params.checksum_id {
        Some(c) if c.is_ascii() => c as u8 as c_char,
        Some(_) => return Err(error::from_rnp_code(error::codes::RNP_ERROR_BAD_PARAMETERS)),
        None => 0,
    };
    let raw = ffi::rnp_entropy_encoding_params_t {
        alphabet: alphabet.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
        entropy_bits: params.entropy_bits,
        group_size: params.group_size,
        disable_group_ids: params.disable_group_ids,
        disable_checksum: params.disable_checksum,
        checksum_bits: params.checksum_bits,
        checksum_id,
        separator: separator.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
    };
    Ok((
        KeepAlive {
            _alphabet: alphabet,
            _separator: separator,
        },
        raw,
    ))
}

/// Generate fresh entropy and encode it as a human-readable string.
///
/// Wraps `rnp_entropy_encode_human_readable`. Both the structured and flat
/// forms are always returned.
pub fn encode_human_readable(
    ctx: &Context,
    params: &EntropyEncodingParams,
) -> Result<EncodedEntropy> {
    let (_keep, raw) = build_params(params)?;
    let mut structured: *mut c_char = ptr::null_mut();
    let mut flat: *mut c_char = ptr::null_mut();
    unsafe {
        check(ffi::rnp_entropy_encode_human_readable(
            ctx.ffi,
            &raw,
            &mut structured,
            &mut flat,
        ))?;
        // Convert both before checking either so a missing pointer never
        // leaks the other allocated buffer.
        let structured = cstr_to_optional_string(structured);
        let flat = cstr_to_optional_string(flat);
        match (structured, flat) {
            (Some(structured), Some(flat)) => Ok(EncodedEntropy { structured, flat }),
            _ => Err(error::Error::NullPointer),
        }
    }
}

/// Parse a structured human-readable entropy encoding and return the flat
/// passphrase form.
///
/// Wraps `rnp_entropy_decode_human_readable`. Returns an error with kind
/// [`ErrorKind::SignatureInvalid`](crate::ErrorKind::SignatureInvalid) if
/// the checksum does not match, and
/// [`ErrorKind::BadParameters`](crate::ErrorKind::BadParameters) for
/// malformed input or invalid params.
pub fn decode_human_readable(
    structured_form: &str,
    params: &EntropyEncodingParams,
) -> Result<String> {
    let input = CString::new(structured_form).map_err(|_| error::Error::NulByte)?;
    let (_keep, raw) = build_params(params)?;
    let mut flat: *mut c_char = ptr::null_mut();
    unsafe {
        check(ffi::rnp_entropy_decode_human_readable(
            input.as_ptr(),
            &raw,
            &mut flat,
        ))?;
        cstr_to_optional_string(flat).ok_or(error::Error::NullPointer)
    }
}

/// Validate the checksum of a structured human-readable entropy encoding
/// without extracting the flat form.
///
/// Wraps `rnp_entropy_encoding_validate`. Returns an error with kind
/// [`ErrorKind::SignatureInvalid`](crate::ErrorKind::SignatureInvalid) if
/// the checksum does not match.
pub fn validate_human_readable(
    structured_form: &str,
    params: &EntropyEncodingParams,
) -> Result<()> {
    let input = CString::new(structured_form).map_err(|_| error::Error::NulByte)?;
    let (_keep, raw) = build_params(params)?;
    unsafe { check(ffi::rnp_entropy_encoding_validate(input.as_ptr(), &raw)) }
}
