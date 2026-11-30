/*
 * Copyright (C) 2011-2021 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */
//! Intel®️ Software Guard Extensions Data Center Attestation Primitives (Intel®️ SGX DCAP)\
//! Rust wrapper for Quote Verification Library
//! ================================================
//!
//! This is a safe wrapper for **sgx-dcap-quoteverify-sys**.

// Doc comments in this crate use `\` hard line-breaks inside list items, which
// triggers clippy::doc_lazy_continuation on the continuation lines.  The
// rendered output is correct; allow the lint rather than reformatting all
// existing API documentation.
#![allow(clippy::doc_lazy_continuation)]

mod error;

use std::ffi::CString;
use std::marker::PhantomData;
use std::mem;
use std::ops::Deref;
use std::os::raw::c_char;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::OnceLock;

use intel_tee_quote_verification_sys as qvl_sys;
use qvl_sys::sgx_ql_qve_collateral_t;

pub use qvl_sys::quote3_error_t;
pub use qvl_sys::sgx_ql_qe_report_info_t;
pub use qvl_sys::sgx_ql_qv_result_t;
pub use qvl_sys::sgx_ql_qv_supplemental_t;
pub use qvl_sys::sgx_ql_request_policy_t;
pub use qvl_sys::sgx_qv_path_type_t;
pub use qvl_sys::tee_supp_data_descriptor_t;

/// Quote Certification Collateral Structure
///
#[derive(Debug, Clone)]
pub struct QuoteCollateral {
    pub major_version: u16,
    pub minor_version: u16,
    pub tee_type: u32,
    pub pck_crl_issuer_chain: Vec<c_char>,
    pub root_ca_crl: Vec<c_char>,
    pub pck_crl: Vec<c_char>,
    pub tcb_info_issuer_chain: Vec<c_char>,
    pub tcb_info: Vec<c_char>,
    pub qe_identity_issuer_chain: Vec<c_char>,
    pub qe_identity: Vec<c_char>,
}

impl QuoteCollateral {
    /// Build a [`QuoteCollateral`] by copying the data referenced by an
    /// `sgx_ql_qve_collateral_t` FFI struct.
    ///
    /// # Safety
    ///
    /// All `*mut c_char` pointers inside `collateral` must be non-null and
    /// point to a valid, initialized buffer of at least the corresponding
    /// `_size` bytes for the duration of the call. The union field
    /// `__bindgen_anon_1` must have its `major_version` / `minor_version`
    /// variant initialized. Typical sound usage is to pass a struct just
    /// returned by `tee_qv_get_collateral` (or an equivalent FFI call) and
    /// not yet freed.
    pub unsafe fn from_raw(collateral: &sgx_ql_qve_collateral_t) -> Self {
        fn raw_ptr_to_vec(data: *mut c_char, len: u32) -> Vec<c_char> {
            assert!(!data.is_null());
            unsafe { slice::from_raw_parts(data, len as _) }.to_vec()
        }

        QuoteCollateral {
            major_version: collateral.__bindgen_anon_1.__bindgen_anon_1.major_version,
            minor_version: collateral.__bindgen_anon_1.__bindgen_anon_1.minor_version,
            tee_type: collateral.tee_type,
            pck_crl_issuer_chain: raw_ptr_to_vec(
                collateral.pck_crl_issuer_chain,
                collateral.pck_crl_issuer_chain_size,
            ),
            root_ca_crl: raw_ptr_to_vec(collateral.root_ca_crl, collateral.root_ca_crl_size),
            pck_crl: raw_ptr_to_vec(collateral.pck_crl, collateral.pck_crl_size),
            tcb_info_issuer_chain: raw_ptr_to_vec(
                collateral.tcb_info_issuer_chain,
                collateral.tcb_info_issuer_chain_size,
            ),
            tcb_info: raw_ptr_to_vec(collateral.tcb_info, collateral.tcb_info_size),
            qe_identity_issuer_chain: raw_ptr_to_vec(
                collateral.qe_identity_issuer_chain,
                collateral.qe_identity_issuer_chain_size,
            ),
            qe_identity: raw_ptr_to_vec(collateral.qe_identity, collateral.qe_identity_size),
        }
    }
}

struct PhantomCollateral<'a> {
    inner: sgx_ql_qve_collateral_t,
    phantom: PhantomData<&'a ()>,
}

impl<'a> From<&'a QuoteCollateral> for PhantomCollateral<'a> {
    fn from(collateral: &'a QuoteCollateral) -> Self {
        PhantomCollateral {
            inner: sgx_ql_qve_collateral_t {
                __bindgen_anon_1: qvl_sys::_sgx_ql_qve_collateral_t__bindgen_ty_1 {
                    __bindgen_anon_1:
                        qvl_sys::_sgx_ql_qve_collateral_t__bindgen_ty_1__bindgen_ty_1 {
                            major_version: collateral.major_version,
                            minor_version: collateral.minor_version,
                        },
                },
                tee_type: collateral.tee_type,
                pck_crl_issuer_chain: collateral.pck_crl_issuer_chain.as_ptr() as _,
                pck_crl_issuer_chain_size: collateral.pck_crl_issuer_chain.len() as _,
                root_ca_crl: collateral.root_ca_crl.as_ptr() as _,
                root_ca_crl_size: collateral.root_ca_crl.len() as _,
                pck_crl: collateral.pck_crl.as_ptr() as _,
                pck_crl_size: collateral.pck_crl.len() as _,
                tcb_info_issuer_chain: collateral.tcb_info_issuer_chain.as_ptr() as _,
                tcb_info_issuer_chain_size: collateral.tcb_info_issuer_chain.len() as _,
                tcb_info: collateral.tcb_info.as_ptr() as _,
                tcb_info_size: collateral.tcb_info.len() as _,
                qe_identity_issuer_chain: collateral.qe_identity_issuer_chain.as_ptr() as _,
                qe_identity_issuer_chain_size: collateral.qe_identity_issuer_chain.len() as _,
                qe_identity: collateral.qe_identity.as_ptr() as _,
                qe_identity_size: collateral.qe_identity.len() as _,
            },
            phantom: PhantomData,
        }
    }
}

fn checked_u32_len(len: usize) -> Result<u32, quote3_error_t> {
    len.try_into()
        .map_err(|_| quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER)
}

fn phantom_collateral(
    collateral: &QuoteCollateral,
) -> Result<PhantomCollateral<'_>, quote3_error_t> {
    checked_u32_len(collateral.pck_crl_issuer_chain.len())?;
    checked_u32_len(collateral.root_ca_crl.len())?;
    checked_u32_len(collateral.pck_crl.len())?;
    checked_u32_len(collateral.tcb_info_issuer_chain.len())?;
    checked_u32_len(collateral.tcb_info.len())?;
    checked_u32_len(collateral.qe_identity_issuer_chain.len())?;
    checked_u32_len(collateral.qe_identity.len())?;
    Ok(PhantomCollateral::from(collateral))
}

fn validate_supplemental_buffer(
    supplemental_data_size: u32,
    supplemental_data: Option<&sgx_ql_qv_supplemental_t>,
) -> Result<(), quote3_error_t> {
    match supplemental_data {
        None if supplemental_data_size == 0 => Ok(()),
        Some(_)
            if supplemental_data_size as usize <= mem::size_of::<sgx_ql_qv_supplemental_t>() =>
        {
            Ok(())
        }
        _ => Err(quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER),
    }
}

impl<'a> Deref for PhantomCollateral<'a> {
    type Target = sgx_ql_qve_collateral_t;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Process-wide QvE loading policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnclaveLoadPolicy {
    Persistent,
    Ephemeral,
    EphemeralQveMultiThread,
    PersistentQveMultiThread,
}

impl EnclaveLoadPolicy {
    fn as_raw(self) -> sgx_ql_request_policy_t {
        match self {
            Self::Persistent => sgx_ql_request_policy_t::SGX_QL_PERSISTENT,
            Self::Ephemeral => sgx_ql_request_policy_t::SGX_QL_EPHEMERAL,
            Self::EphemeralQveMultiThread => {
                sgx_ql_request_policy_t::SGX_QL_EPHEMERAL_QVE_MULTI_THREAD
            }
            Self::PersistentQveMultiThread => {
                sgx_ql_request_policy_t::SGX_QL_PERSISTENT_QVE_MULTI_THREAD
            }
        }
    }
}

/// Error returned while initializing the process-wide QvE loading policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclaveLoadPolicyError {
    Native(QuoteVerificationError),
    AlreadyConfigured {
        configured: EnclaveLoadPolicy,
        requested: EnclaveLoadPolicy,
    },
}

impl std::fmt::Display for EnclaveLoadPolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Native(error) => write!(formatter, "{error}"),
            Self::AlreadyConfigured {
                configured,
                requested,
            } => write!(
                formatter,
                "QvE loading policy is already configured as {configured:?}; \
                 cannot change it to {requested:?}"
            ),
        }
    }
}

impl std::error::Error for EnclaveLoadPolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Native(error) => Some(error),
            Self::AlreadyConfigured { .. } => None,
        }
    }
}

static ENCLAVE_LOAD_POLICY: OnceLock<Result<EnclaveLoadPolicy, QuoteVerificationError>> =
    OnceLock::new();

fn initialize_enclave_load_policy_with<F>(
    state: &OnceLock<Result<EnclaveLoadPolicy, QuoteVerificationError>>,
    requested: EnclaveLoadPolicy,
    initialize: F,
) -> Result<(), EnclaveLoadPolicyError>
where
    F: FnOnce(EnclaveLoadPolicy) -> Result<(), QuoteVerificationError>,
{
    match *state.get_or_init(|| initialize(requested).map(|()| requested)) {
        Ok(configured) if configured == requested => Ok(()),
        Ok(configured) => Err(EnclaveLoadPolicyError::AlreadyConfigured {
            configured,
            requested,
        }),
        Err(error) => Err(EnclaveLoadPolicyError::Native(error)),
    }
}

/// Initializes the process-wide QvE loading policy exactly once.
///
/// The first call invokes the native library and caches its result. Concurrent
/// and later calls requesting the same policy receive that cached result
/// without calling the native setter again. A later request for a different
/// policy returns [`EnclaveLoadPolicyError::AlreadyConfigured`].
///
/// Native initialization failures are also cached because the native setter is
/// a one-time process-wide operation.
///
/// # Example
///
/// ```
/// use intel_tee_quote_verification_rs::{
///     initialize_enclave_load_policy, EnclaveLoadPolicy,
/// };
///
/// initialize_enclave_load_policy(EnclaveLoadPolicy::PersistentQveMultiThread)?;
///
/// # Ok::<(), intel_tee_quote_verification_rs::EnclaveLoadPolicyError>(())
/// ```
pub fn initialize_enclave_load_policy(
    policy: EnclaveLoadPolicy,
) -> Result<(), EnclaveLoadPolicyError> {
    initialize_enclave_load_policy_with(&ENCLAVE_LOAD_POLICY, policy, |policy| {
        match sgx_qv_set_enclave_load_policy(policy.as_raw()) {
            quote3_error_t::SGX_QL_SUCCESS => Ok(()),
            error => Err(error.into()),
        }
    })
}

/// When the Quoting Verification Library is linked to a process, it needs to know the proper enclave loading policy.
/// The library may be linked with a long lived process, such as a service, where it can load the enclaves and leave
/// them loaded (persistent). This better ensures that the enclaves will be available upon quote requests and not subject
/// to EPC limitations if loaded on demand. However, if the Quoting library is linked with an application process, there
/// may be many applications with the Quoting library and a better utilization of EPC is to load and unloaded the quoting
/// enclaves on demand (ephemeral).  The library will be shipped with a default policy of loading enclaves and leaving
/// them loaded until the library is unloaded (PERSISTENT). If the policy is set to EPHEMERAL, then the QE and PCE will
/// be loaded and unloaded on-demand.  If either enclave is already loaded when the policy is change to EPHEMERAL, the
/// enclaves will be unloaded before returning.
///
/// # Param
/// - **policy**\
/// Set the requested enclave loading policy to either *SGX_QL_PERSISTENT*, *SGX_QL_EPHEMERAL* or *SGX_QL_DEFAULT*.
///
/// # Return
/// - ***SGX_QL_SUCCESS***\
/// Successfully set the enclave loading policy for the quoting library's enclaves.\
/// - ***SGX_QL_UNSUPPORTED_LOADING_POLICY***\
/// The selected policy is not support by the quoting library.\
/// - ***SGX_QL_ERROR_UNEXPECTED***\
/// Unexpected internal error.
///
/// # Examples
/// ```
/// use intel_tee_quote_verification_rs::*;
///
/// let policy = sgx_ql_request_policy_t::SGX_QL_DEFAULT;
/// let ret = sgx_qv_set_enclave_load_policy(policy);
///
/// assert_eq!(ret, quote3_error_t::SGX_QL_SUCCESS);
/// ```
pub fn sgx_qv_set_enclave_load_policy(policy: sgx_ql_request_policy_t) -> quote3_error_t {
    unsafe { qvl_sys::sgx_qv_set_enclave_load_policy(policy) }
}

/// Get SGX supplemental data required size.
///
/// # Return
/// Size of the supplemental data in bytes.
///
/// Status code of the operation, one of:
/// - *SGX_QL_ERROR_INVALID_PARAMETER*
/// - *SGX_QL_ERROR_QVL_QVE_MISMATCH*
/// - *SGX_QL_ENCLAVE_LOAD_ERROR*
///
/// # Examples
/// ```
/// use intel_tee_quote_verification_rs::*;
///
/// let data_size = sgx_qv_get_quote_supplemental_data_size().unwrap();
///
/// assert_eq!(data_size, std::mem::size_of::<sgx_ql_qv_supplemental_t>() as u32);
/// ```
pub fn sgx_qv_get_quote_supplemental_data_size() -> Result<u32, quote3_error_t> {
    let mut data_size = 0u32;
    match unsafe { qvl_sys::sgx_qv_get_quote_supplemental_data_size(&mut data_size) } {
        quote3_error_t::SGX_QL_SUCCESS => Ok(data_size),
        error_code => Err(error_code),
    }
}

/// Perform SGX ECDSA quote verification.
///
/// # Param
/// - **quote**\
/// SGX Quote, presented as u8 vector.
/// - **quote_collateral**\
/// Quote Certification Collateral provided by the caller.
/// - **expiration_check_date**\
/// This is the date that the QvE will use to determine if any of the inputted collateral have expired.
/// - **qve_report_info**\
/// This parameter can be used in 2 ways.\
///     - If qve_report_info is NOT None, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.\
///     - if qve_report_info is None, the API will use QVL library to perform quote verification, note that the results can not be cryptographically authenticated in this mode.
/// - **supplemental_data_size**\
/// Size of the supplemental data (in bytes).
/// - **supplemental_data**\
/// The parameter is optional. If it is None, supplemental_data_size must be 0.
///
/// # Return
/// Result type of (collateral_expiration_status, verification_result).
///
/// Status code of the operation, one of:
/// - *SGX_QL_ERROR_INVALID_PARAMETER*
/// - *SGX_QL_QUOTE_FORMAT_UNSUPPORTED*
/// - *SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED*
/// - *SGX_QL_UNABLE_TO_GENERATE_REPORT*
/// - *SGX_QL_CRL_UNSUPPORTED_FORMAT*
/// - *SGX_QL_ERROR_UNEXPECTED*
///
pub fn sgx_qv_verify_quote(
    quote: &[u8],
    quote_collateral: Option<&QuoteCollateral>,
    expiration_check_date: i64,
    qve_report_info: Option<&mut sgx_ql_qe_report_info_t>,
    supplemental_data_size: u32,
    supplemental_data: Option<&mut sgx_ql_qv_supplemental_t>,
) -> Result<(u32, sgx_ql_qv_result_t), quote3_error_t> {
    validate_supplemental_buffer(supplemental_data_size, supplemental_data.as_deref())?;
    let quote_size = checked_u32_len(quote.len())?;
    let mut collateral_expiration_status = 1u32;
    let mut quote_verification_result = sgx_ql_qv_result_t::SGX_QL_QV_RESULT_UNSPECIFIED;

    let quote_collateral = quote_collateral.map(phantom_collateral).transpose()?;
    let p_quote_collateral = quote_collateral.as_deref().map_or(ptr::null(), |p| p);
    let p_qve_report_info = qve_report_info.map_or(ptr::null_mut(), |p| p);
    let p_supplemental_data = supplemental_data.map_or(ptr::null_mut(), |p| p);

    match unsafe {
        qvl_sys::sgx_qv_verify_quote(
            quote.as_ptr(),
            quote_size,
            p_quote_collateral,
            expiration_check_date,
            &mut collateral_expiration_status,
            &mut quote_verification_result,
            p_qve_report_info,
            supplemental_data_size,
            p_supplemental_data as _,
        )
    } {
        quote3_error_t::SGX_QL_SUCCESS => {
            Ok((collateral_expiration_status, quote_verification_result))
        }
        error_code => Err(error_code),
    }
}

/// Get TDX supplemental data required size.
///
/// # Return
/// Size of the supplemental data in bytes.
///
/// Status code of the operation, one of:
/// - *SGX_QL_ERROR_INVALID_PARAMETER*
/// - *SGX_QL_ERROR_QVL_QVE_MISMATCH*
/// - *SGX_QL_ENCLAVE_LOAD_ERROR*
///
/// # Examples
/// ```
/// use intel_tee_quote_verification_rs::*;
///
/// let data_size = tdx_qv_get_quote_supplemental_data_size().unwrap();
///
/// assert_eq!(data_size, std::mem::size_of::<sgx_ql_qv_supplemental_t>() as u32);
/// ```
pub fn tdx_qv_get_quote_supplemental_data_size() -> Result<u32, quote3_error_t> {
    let mut data_size = 0u32;
    match unsafe { qvl_sys::tdx_qv_get_quote_supplemental_data_size(&mut data_size) } {
        quote3_error_t::SGX_QL_SUCCESS => Ok(data_size),
        error_code => Err(error_code),
    }
}

/// Perform TDX ECDSA quote verification.
///
/// # Param
/// - **quote**\
/// TDX Quote, presented as u8 vector.
/// - **quote_collateral**\
/// Quote Certification Collateral provided by the caller.
/// - **expiration_check_date**\
/// This is the date that the QvE will use to determine if any of the inputted collateral have expired.
/// - **qve_report_info**\
/// This parameter can be used in 2 ways.\
///     - If qve_report_info is NOT None, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.\
///     - if qve_report_info is None, the API will use QVL library to perform quote verification, note that the results can not be cryptographically authenticated in this mode.
/// - **supplemental_data_size**\
/// Size of the supplemental data (in bytes).
/// - **supplemental_data**\
/// The parameter is optional. If it is None, supplemental_data_size must be 0.
///
/// # Return
/// Result type of (collateral_expiration_status, verification_result).
///
/// Status code of the operation, one of:
/// - *SGX_QL_ERROR_INVALID_PARAMETER*
/// - *SGX_QL_QUOTE_FORMAT_UNSUPPORTED*
/// - *SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED*
/// - *SGX_QL_UNABLE_TO_GENERATE_REPORT*
/// - *SGX_QL_CRL_UNSUPPORTED_FORMAT*
/// - *SGX_QL_ERROR_UNEXPECTED*
///
pub fn tdx_qv_verify_quote(
    quote: &[u8],
    quote_collateral: Option<&QuoteCollateral>,
    expiration_check_date: i64,
    qve_report_info: Option<&mut sgx_ql_qe_report_info_t>,
    supplemental_data_size: u32,
    supplemental_data: Option<&mut sgx_ql_qv_supplemental_t>,
) -> Result<(u32, sgx_ql_qv_result_t), quote3_error_t> {
    validate_supplemental_buffer(supplemental_data_size, supplemental_data.as_deref())?;
    let quote_size = checked_u32_len(quote.len())?;
    let mut collateral_expiration_status = 1u32;
    let mut quote_verification_result = sgx_ql_qv_result_t::SGX_QL_QV_RESULT_UNSPECIFIED;

    let quote_collateral = quote_collateral.map(phantom_collateral).transpose()?;
    let p_quote_collateral = quote_collateral.as_deref().map_or(ptr::null(), |p| p);
    let p_qve_report_info = qve_report_info.map_or(ptr::null_mut(), |p| p);
    let p_supplemental_data = supplemental_data.map_or(ptr::null_mut(), |p| p);

    match unsafe {
        qvl_sys::tdx_qv_verify_quote(
            quote.as_ptr(),
            quote_size,
            p_quote_collateral,
            expiration_check_date,
            &mut collateral_expiration_status,
            &mut quote_verification_result,
            p_qve_report_info,
            supplemental_data_size,
            p_supplemental_data as _,
        )
    } {
        quote3_error_t::SGX_QL_SUCCESS => {
            Ok((collateral_expiration_status, quote_verification_result))
        }
        error_code => Err(error_code),
    }
}

/// Set the full path of QVE and QPL library.\
/// The function takes the enum and the corresponding full path.
///
/// # Param
/// - **path_type**\
/// The type of binary being passed in.
/// - **path**\
/// It should be a valid full path.
///
/// # Return
/// - ***SGX_QL_SUCCESS***\
/// Successfully set the full path.
/// - ***SGX_QL_ERROR_INVALID_PARAMETER***\
/// Path is not a valid full path or the path is too long.
///
#[cfg(target_os = "linux")]
pub fn sgx_qv_set_path(path_type: sgx_qv_path_type_t, path: &str) -> quote3_error_t {
    match CString::new(path) {
        Ok(path) => unsafe { qvl_sys::sgx_qv_set_path(path_type, path.as_ptr()) },
        _ => quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER,
    }
}

/// Get quote verification collateral.
///
/// # Param
/// - **quote**\
/// SGX/TDX Quote, presented as u8 vector.
///
/// # Return
/// Result type of quote_collecteral.
///
/// - **quote_collateral**\
/// This is the Quote Certification Collateral retrieved based on Quote.
///
/// Status code of the operation, one of:
/// - *SGX_QL_ERROR_INVALID_PARAMETER*
/// - *SGX_QL_PLATFORM_LIB_UNAVAILABLE*
/// - *SGX_QL_PCK_CERT_CHAIN_ERROR*
/// - *SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT*
/// - *SGX_QL_QUOTE_FORMAT_UNSUPPORTED*
/// - *SGX_QL_OUT_OF_MEMORY*
/// - *SGX_QL_NO_QUOTE_COLLATERAL_DATA*
/// - *SGX_QL_ERROR_UNEXPECTED*
///
pub fn tee_qv_get_collateral(quote: &[u8]) -> Result<QuoteCollateral, quote3_error_t> {
    struct NativeCollateral(Option<NonNull<u8>>);

    impl NativeCollateral {
        fn free(mut self) -> quote3_error_t {
            let ptr = self.0.take().expect("native collateral pointer").as_ptr();
            unsafe { qvl_sys::tee_qv_free_collateral(ptr) }
        }
    }

    impl Drop for NativeCollateral {
        fn drop(&mut self) {
            if let Some(ptr) = self.0.take() {
                unsafe {
                    qvl_sys::tee_qv_free_collateral(ptr.as_ptr());
                }
            }
        }
    }

    let quote_size = checked_u32_len(quote.len())?;
    let mut buf = ptr::null_mut();
    let mut buf_len = 0u32;

    match unsafe {
        qvl_sys::tee_qv_get_collateral(quote.as_ptr(), quote_size, &mut buf, &mut buf_len)
    } {
        quote3_error_t::SGX_QL_SUCCESS => {
            let buf = NonNull::new(buf).ok_or(quote3_error_t::SGX_QL_ERROR_UNEXPECTED)?;
            let native = NativeCollateral(Some(buf));
            if buf_len < mem::size_of::<sgx_ql_qve_collateral_t>() as u32
                || buf
                    .as_ptr()
                    .align_offset(mem::align_of::<sgx_ql_qve_collateral_t>())
                    != 0
            {
                return Err(quote3_error_t::SGX_QL_ERROR_UNEXPECTED);
            }

            let collateral = unsafe {
                QuoteCollateral::from_raw(&*buf.as_ptr().cast::<sgx_ql_qve_collateral_t>())
            };

            match native.free() {
                quote3_error_t::SGX_QL_SUCCESS => Ok(collateral),
                error_code => Err(error_code),
            }
        }
        error_code => Err(error_code),
    }
}

/// Get supplemental data latest version and required size, support both SGX and TDX.
///
/// # Param
/// - **quote**\
/// SGX/TDX Quote, presented as u8 vector.
///
/// # Return
/// Result type of (version, data_size) tuple.
///
/// - **version**\
/// Latest version of the supplemental data.
/// - **data_size**\
/// The size of the buffer in bytes required to contain all of the supplemental data.
///
pub fn tee_get_supplemental_data_version_and_size(
    quote: &[u8],
) -> Result<(u32, u32), quote3_error_t> {
    let quote_size = checked_u32_len(quote.len())?;
    let mut version = 0u32;
    let mut data_size = 0u32;

    match unsafe {
        qvl_sys::tee_get_supplemental_data_version_and_size(
            quote.as_ptr(),
            quote_size,
            &mut version,
            &mut data_size,
        )
    } {
        quote3_error_t::SGX_QL_SUCCESS => Ok((version, data_size)),
        error_code => Err(error_code),
    }
}

/// Result of a completed quote verification operation.
///
/// A successful operation does not necessarily mean that the quote should be
/// accepted. Applications must evaluate [`Self::verification_result`] and
/// [`Self::collateral_is_expired`] according to their attestation policy.
#[derive(Debug)]
pub struct VerificationReport {
    verification_result: sgx_ql_qv_result_t,
    collateral_is_expired: bool,
    supplemental_data: SupplementalData,
}

impl VerificationReport {
    pub fn verification_result(&self) -> VerificationStatus {
        VerificationStatus::from(self.verification_result)
    }

    /// Access the native result code for advanced interoperability.
    pub fn raw_verification_result(&self) -> sgx_ql_qv_result_t {
        self.verification_result
    }
}

/// Rust representation of a native quote-verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerificationStatus {
    Ok,
    ConfigNeeded,
    OutOfDate,
    OutOfDateConfigNeeded,
    InvalidSignature,
    Revoked,
    Unspecified,
    SoftwareHardeningNeeded,
    ConfigAndSoftwareHardeningNeeded,
    TdRelaunchAdvised,
    TdRelaunchAdvisedConfigNeeded,
    Unknown(u32),
}

impl From<sgx_ql_qv_result_t> for VerificationStatus {
    fn from(result: sgx_ql_qv_result_t) -> Self {
        match result {
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_OK => Self::Ok,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_CONFIG_NEEDED => Self::ConfigNeeded,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_OUT_OF_DATE => Self::OutOfDate,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED => {
                Self::OutOfDateConfigNeeded
            }
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_INVALID_SIGNATURE => Self::InvalidSignature,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_REVOKED => Self::Revoked,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_UNSPECIFIED => Self::Unspecified,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_SW_HARDENING_NEEDED => {
                Self::SoftwareHardeningNeeded
            }
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED => {
                Self::ConfigAndSoftwareHardeningNeeded
            }
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_TD_RELAUNCH_ADVISED => Self::TdRelaunchAdvised,
            sgx_ql_qv_result_t::SGX_QL_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED => {
                Self::TdRelaunchAdvisedConfigNeeded
            }
            unknown => Self::Unknown(unknown.0),
        }
    }
}

/// Error returned by the high-level quote-verification API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteVerificationError(quote3_error_t);

impl QuoteVerificationError {
    /// Numeric DCAP error code returned by the native library.
    pub fn code(self) -> u32 {
        self.0 .0
    }

    /// Human-readable DCAP error including its numeric code.
    pub fn description(self) -> String {
        error::describe_error(self.0)
    }

    /// Access the native error code for advanced interoperability.
    pub fn as_raw(self) -> quote3_error_t {
        self.0
    }
}

impl std::fmt::Display for QuoteVerificationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "quote verification failed: {}",
            self.description()
        )
    }
}

impl std::error::Error for QuoteVerificationError {}

impl From<quote3_error_t> for QuoteVerificationError {
    fn from(error: quote3_error_t) -> Self {
        Self(error)
    }
}

impl VerificationReport {
    pub fn collateral_is_expired(&self) -> bool {
        self.collateral_is_expired
    }

    pub fn supplemental_data(&self) -> &SupplementalData {
        &self.supplemental_data
    }
}

/// Supplemental quote-verification data owned by Rust.
pub struct SupplementalData {
    inner: sgx_ql_qv_supplemental_t,
    version: u32,
}

impl std::fmt::Debug for SupplementalData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupplementalData")
            .field("version", &self.version())
            .field("major_version", &self.major_version())
            .field("minor_version", &self.minor_version())
            .field("advisory_ids", &self.advisory_ids())
            .finish_non_exhaustive()
    }
}

impl SupplementalData {
    /// Combined native major/minor version reported for this data.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Major supplemental-data version.
    pub fn major_version(&self) -> u16 {
        unsafe { self.inner.__bindgen_anon_1.__bindgen_anon_1.major_version }
    }

    /// Minor supplemental-data version.
    pub fn minor_version(&self) -> u16 {
        unsafe { self.inner.__bindgen_anon_1.__bindgen_anon_1.minor_version }
    }

    /// Advisory identifiers as a bounded byte string, excluding the trailing NUL.
    pub fn advisory_ids(&self) -> &[u8] {
        let bytes = unsafe {
            slice::from_raw_parts(
                self.inner.sa_list.as_ptr().cast::<u8>(),
                self.inner.sa_list.len(),
            )
        };
        let len = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bytes.len());
        &bytes[..len]
    }

    /// Access the ABI type for advanced interoperability.
    pub fn as_raw(&self) -> &sgx_ql_qv_supplemental_t {
        &self.inner
    }
}

/// Verify an SGX or TDX quote through the untrusted Quote Verification Library.
///
/// This is the preferred high-level entry point. Supplemental storage and its
/// native descriptor are constructed internally, so callers cannot provide an
/// invalid pointer/length pair.
pub fn verify_quote(
    quote: &[u8],
    quote_collateral: Option<&QuoteCollateral>,
    expiration_check_date: i64,
) -> Result<VerificationReport, QuoteVerificationError> {
    let (version, data_size) = tee_get_supplemental_data_version_and_size(quote)?;
    if data_size as usize > mem::size_of::<sgx_ql_qv_supplemental_t>() {
        return Err(quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER.into());
    }

    let mut supplemental_data = sgx_ql_qv_supplemental_t::default();
    let mut descriptor = tee_supp_data_descriptor_t {
        major_version: 0,
        data_size,
        p_data: (&mut supplemental_data as *mut sgx_ql_qv_supplemental_t).cast::<u8>(),
    };

    let (collateral_expiration_status, verification_result) = unsafe {
        tee_verify_quote(
            quote,
            quote_collateral,
            expiration_check_date,
            None,
            Some(&mut descriptor),
        )
    }?;

    Ok(VerificationReport {
        verification_result,
        collateral_is_expired: collateral_expiration_status != 0,
        supplemental_data: SupplementalData {
            inner: supplemental_data,
            version,
        },
    })
}

/// Perform quote verification for SGX and TDX.\
/// This API works the same as the old one, but takes a new parameter to describe the supplemental data (supp_data_descriptor).
///
/// # Param
/// - **quote**\
/// SGX/TDX Quote, presented as u8 vector.
/// - **quote_collateral**\
/// Quote Certification Collateral provided by the caller.
/// - **expiration_check_date**\
/// This is the date that the QvE will use to determine if any of the inputted collateral have expired.
/// - **qve_report_info**\
/// This parameter can be used in 2 ways.\
///     - If qve_report_info is NOT None, the API will use Intel QvE to perform quote verification, and QvE will generate a report using the target_info in sgx_ql_qe_report_info_t structure.\
///     - if qve_report_info is None, the API will use QVL library to perform quote verification, note that the results can not be cryptographically authenticated in this mode.
/// - **supp_datal_descriptor**\
/// *tee_supp_data_descriptor_t* structure.\
/// You can specify the major version of supplemental data by setting supp_datal_descriptor.major_version.\
/// If supp_datal_descriptor is None, no supplemental data is returned.\
/// If supp_datal_descriptor.major_version == 0, then return the latest version of the *sgx_ql_qv_supplemental_t* structure.\
/// If supp_datal_descriptor.major_version <= latest supported version, return the latest minor version associated with that major version.\
/// If supp_datal_descriptor.major_version > latest supported version, return an error *SGX_QL_SUPPLEMENTAL_DATA_VERSION_NOT_SUPPORTED*.
///
/// # Return
/// Result type of (collateral_expiration_status, verification_result).
///
/// Status code of the operation, one of:
/// - *SGX_QL_ERROR_INVALID_PARAMETER*
/// - *SGX_QL_QUOTE_FORMAT_UNSUPPORTED*
/// - *SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED*
/// - *SGX_QL_UNABLE_TO_GENERATE_REPORT*
/// - *SGX_QL_CRL_UNSUPPORTED_FORMAT*
/// - *SGX_QL_ERROR_UNEXPECTED*
///
/// # Safety
///
/// `supp_data_descriptor` carries the raw `*mut u8` `p_data` and `u32`
/// `data_size` fields of `tee_supp_data_descriptor_t`, which are forwarded
/// unchecked to the C library. The caller must guarantee that, when
/// `supp_data_descriptor` is `Some`, either `data_size == 0` and `p_data`
/// is unused, or `p_data` points to a writable, properly aligned buffer of
/// at least `data_size` bytes that remains valid for the duration of the
/// call and is not aliased.
pub unsafe fn tee_verify_quote(
    quote: &[u8],
    quote_collateral: Option<&QuoteCollateral>,
    expiration_check_date: i64,
    qve_report_info: Option<&mut sgx_ql_qe_report_info_t>,
    supp_data_descriptor: Option<&mut tee_supp_data_descriptor_t>,
) -> Result<(u32, sgx_ql_qv_result_t), quote3_error_t> {
    let quote_size = checked_u32_len(quote.len())?;
    let mut collateral_expiration_status = 1u32;
    let mut quote_verification_result = sgx_ql_qv_result_t::SGX_QL_QV_RESULT_UNSPECIFIED;

    let quote_collateral = quote_collateral.map(phantom_collateral).transpose()?;
    let p_quote_collateral = quote_collateral.as_deref().map_or(ptr::null(), |p| p);
    let p_qve_report_info = qve_report_info.map_or(ptr::null_mut(), |p| p);
    let p_supp_data_descriptor = supp_data_descriptor.map_or(ptr::null_mut(), |p| p);

    match unsafe {
        qvl_sys::tee_verify_quote(
            quote.as_ptr(),
            quote_size,
            p_quote_collateral as _,
            expiration_check_date,
            &mut collateral_expiration_status,
            &mut quote_verification_result,
            p_qve_report_info,
            p_supp_data_descriptor,
        )
    } {
        quote3_error_t::SGX_QL_SUCCESS => {
            Ok((collateral_expiration_status, quote_verification_result))
        }
        error_code => Err(error_code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn supplemental_size_requires_a_buffer() {
        assert_eq!(
            validate_supplemental_buffer(1, None),
            Err(quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn supplemental_size_cannot_exceed_buffer_capacity() {
        let supplemental = sgx_ql_qv_supplemental_t::default();
        let oversized = u32::try_from(mem::size_of::<sgx_ql_qv_supplemental_t>() + 1).unwrap();

        assert_eq!(
            validate_supplemental_buffer(oversized, Some(&supplemental)),
            Err(quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn quote_lengths_are_checked_before_ffi() {
        assert_eq!(
            checked_u32_len(usize::MAX),
            Err(quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn enclave_load_policy_is_initialized_once() {
        let state = OnceLock::new();
        let calls = AtomicUsize::new(0);

        for _ in 0..2 {
            assert_eq!(
                initialize_enclave_load_policy_with(
                    &state,
                    EnclaveLoadPolicy::PersistentQveMultiThread,
                    |_| {
                        calls.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    },
                ),
                Ok(())
            );
        }

        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn enclave_load_policy_rejects_a_different_later_policy() {
        let state = OnceLock::new();
        initialize_enclave_load_policy_with(&state, EnclaveLoadPolicy::Persistent, |_| Ok(()))
            .unwrap();

        assert_eq!(
            initialize_enclave_load_policy_with(&state, EnclaveLoadPolicy::Ephemeral, |_| panic!(
                "native setter must not be called again"
            ),),
            Err(EnclaveLoadPolicyError::AlreadyConfigured {
                configured: EnclaveLoadPolicy::Persistent,
                requested: EnclaveLoadPolicy::Ephemeral,
            })
        );
    }

    #[test]
    fn enclave_load_policy_caches_native_failure() {
        let state = OnceLock::new();
        let calls = AtomicUsize::new(0);

        for _ in 0..2 {
            assert_eq!(
                initialize_enclave_load_policy_with(
                    &state,
                    EnclaveLoadPolicy::PersistentQveMultiThread,
                    |_| {
                        calls.fetch_add(1, Ordering::Relaxed);
                        Err(quote3_error_t::SGX_QL_ERROR_UNEXPECTED.into())
                    },
                ),
                Err(EnclaveLoadPolicyError::Native(
                    quote3_error_t::SGX_QL_ERROR_UNEXPECTED.into()
                ))
            );
        }

        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quote_verification_error_decodes_known_native_code() {
        let error = QuoteVerificationError::from(quote3_error_t::SGX_QL_ERROR_INVALID_PARAMETER);

        assert_eq!(error.code(), 0xe002);
        assert_eq!(
            error.to_string(),
            "quote verification failed: 0xe002 - The platform quote provider library rejected the input."
        );
    }

    #[test]
    fn quote_verification_error_preserves_unknown_native_code() {
        let error = QuoteVerificationError::from(quote3_error_t(0xffff));

        assert_eq!(error.code(), 0xffff);
        assert_eq!(
            error.to_string(),
            "quote verification failed: 0xffff - Unrecognized DCAP error code."
        );
    }
}
