//! Signed and encrypted key backup archives.
//!
//! Wraps `rnp_backup_archive_create` and `rnp_backup_archive_load`
//! (librnp 0.19.0). An archive is a standard OpenPGP message: the
//! transferable secret keys are concatenated into a literal data block,
//! signed by a signing key, and encrypted to an encryption key. Loading
//! decrypts, verifies the signature, and imports the recovered secret keys
//! into the context's secret keyring.

use crate::algorithm::{Cipher, Hash};
use crate::context::Context;
use crate::encrypt::AeadType;
use crate::error::{self, Result, check};
use crate::ffi;
use crate::key::Key;
use crate::ops::{Input, Output};
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

/// Parameters for [`create_backup_archive`]. `None` fields take librnp's
/// defaults.
#[derive(Clone, Debug, Default)]
pub struct BackupArchiveParams {
    pub(crate) hash: Option<Hash>,
    pub(crate) cipher: Option<Cipher>,
    pub(crate) aead: Option<AeadType>,
}

impl BackupArchiveParams {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hash algorithm for the archive signature.
    pub fn hash(mut self, hash: Hash) -> Self {
        self.hash = Some(hash);
        self
    }

    /// Cipher for archive encryption.
    pub fn cipher(mut self, cipher: Cipher) -> Self {
        self.cipher = Some(cipher);
        self
    }

    /// AEAD algorithm for archive encryption.
    pub fn aead(mut self, aead: AeadType) -> Self {
        self.aead = Some(aead);
        self
    }
}

/// Create a signed and encrypted backup archive of one or more secret keys.
///
/// Wraps `rnp_backup_archive_create`, returning the archive bytes. Each key
/// in `keys_to_backup` is exported as a transferable secret key (with
/// subkeys) into a single literal data block, signed with `signing_key`,
/// and encrypted to `encryption_key`.
pub fn create_backup_archive(
    ctx: &Context,
    keys_to_backup: &[&Key<'_>],
    signing_key: &Key<'_>,
    encryption_key: &Key<'_>,
    params: &BackupArchiveParams,
) -> Result<Vec<u8>> {
    let mut output = Output::to_memory()?;
    create_backup_archive_to(
        ctx,
        keys_to_backup,
        signing_key,
        encryption_key,
        params,
        &mut output,
    )?;
    output.into_bytes()
}

/// As [`create_backup_archive`], writing the archive to a caller-supplied
/// [`Output`].
pub fn create_backup_archive_to(
    ctx: &Context,
    keys_to_backup: &[&Key<'_>],
    signing_key: &Key<'_>,
    encryption_key: &Key<'_>,
    params: &BackupArchiveParams,
    output: &mut Output,
) -> Result<()> {
    if keys_to_backup.is_empty() {
        return Err(error::from_rnp_code(error::codes::RNP_ERROR_BAD_PARAMETERS));
    }
    let hash = params
        .hash
        .map(|h| CString::new(h.as_str()).expect("hash names contain no NUL"));
    let cipher = params
        .cipher
        .map(|c| CString::new(c.as_str()).expect("cipher names contain no NUL"));
    let aead = params
        .aead
        .map(|a| CString::new(a.as_str()).expect("AEAD names contain no NUL"));
    let raw = ffi::rnp_backup_archive_params_t {
        hash: c_ptr(&hash),
        cipher: c_ptr(&cipher),
        aead: c_ptr(&aead),
    };
    let mut handles: Vec<ffi::rnp_key_handle_t> = keys_to_backup.iter().map(|k| k.handle).collect();
    unsafe {
        check(ffi::rnp_backup_archive_create(
            ctx.ffi,
            handles.as_mut_ptr(),
            handles.len(),
            signing_key.handle,
            encryption_key.handle,
            &raw,
            output.as_ptr(),
        ))
    }
}

/// Decrypt and verify a backup archive, importing all recovered secret keys
/// into `ctx`'s secret keyring.
///
/// Wraps `rnp_backup_archive_load`. `decryption_key` is the secret key
/// matching the encryption key used at creation time; `signing_key_public`
/// is the public component of the signing key. If the signature does not
/// verify, no keys are imported.
pub fn load_backup_archive(
    ctx: &Context,
    archive: &[u8],
    decryption_key: &Key<'_>,
    signing_key_public: &Key<'_>,
) -> Result<()> {
    let input = Input::from_memory(archive)?;
    load_backup_archive_from_input(ctx, &input, decryption_key, signing_key_public)
}

/// As [`load_backup_archive`], over a caller-built [`Input`].
pub fn load_backup_archive_from_input(
    ctx: &Context,
    input: &Input,
    decryption_key: &Key<'_>,
    signing_key_public: &Key<'_>,
) -> Result<()> {
    unsafe {
        check(ffi::rnp_backup_archive_load(
            ctx.ffi,
            input.as_ptr(),
            decryption_key.handle,
            signing_key_public.handle,
        ))
    }
}

fn c_ptr(opt: &Option<CString>) -> *const c_char {
    opt.as_ref().map_or(ptr::null(), |s| s.as_ptr())
}
