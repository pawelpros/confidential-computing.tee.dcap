# Rust Bindings Refactor Plan

## Scope

This plan covers the two high-level Rust wrappers and their directly related
FFI/build boundaries:

- `QuoteVerification/dcap_quoteverify/sgx-dcap-quoteverify-rs`
- `QuoteVerification/dcap_quoteverify/sgx-dcap-quoteverify-sys`
- `QuoteGeneration/quote_wrapper/td-ql-logic-rs`
- `QuoteGeneration/quote_wrapper/td-ql-logic-sys`

The goal is to provide idiomatic, safe Rust APIs while keeping generated
bindings, C/C++ ownership rules, native buffer descriptors, and raw pointers
out of normal application code.

## Objectives

1. Safe Rust callers must not be able to trigger undefined behavior through
   public safe APIs.
2. High-level callers should use owned values, slices, typed results, and RAII
   handles instead of bindgen structures and raw pointers.
3. Native allocation, deallocation, buffer sizing, and descriptor construction
   must be private implementation details.
4. Ordinary consumer builds should use reviewed packaged bindings and should
   not run bindgen or require native development headers.
5. Raw interoperability should remain available only through clearly marked
   advanced or unsafe APIs.
6. Operation success must remain distinct from attestation-policy acceptance.
7. Unknown native error and verification codes must be preserved without
   creating invalid Rust enum values.

## Findings

### Sighting S-43: raw collateral conversion

The original issue described a safe
`From<sgx_ql_qve_collateral_t> for QuoteCollateral` implementation that copied
from caller-controlled raw pointers. Such a `From` implementation was unsound
because safe callers could fabricate dangling, misaligned, or undersized
pointer/length pairs.

The current baseline had already replaced that implementation with:

```rust
pub unsafe fn QuoteCollateral::from_raw(
    collateral: &sgx_ql_qve_collateral_t,
) -> QuoteCollateral
```

This resolves the original unsafe-in-safe API. The remaining design issue is
that raw conversion is still publicly visible and native collateral cleanup
was performed manually after conversion.

### Sighting S-42: raw TD attestation context

The original issue described safe functions that accepted
`*mut tee_att_config_t`, permitting double-free, use-after-free, and invalid
pointer use from safe Rust.

The current baseline had already marked all context-consuming functions
`unsafe`. This resolves the original unsafe-in-safe API but leaves ownership,
cleanup, and method sequencing to callers.

### Supplemental-data capacity defect

The legacy safe SGX and TDX verification wrappers accepted:

- `Option<&mut sgx_ql_qv_supplemental_t>`
- an independent `supplemental_data_size: u32`

The size could exceed the referenced allocation. Native verification error
paths clear the caller-provided number of bytes, so safe Rust could cause an
out-of-bounds write.

This issue must be treated as a safety fix independently of the broader API
redesign.

### Consumer-side binding generation

Ordinary `sgx-dcap-quoteverify-sys` builds previously ran bindgen against the
installed native headers. The docs.rs path already used packaged prebuilt
bindings, demonstrating that generation could be separated from consumption.

Consumer-side generation has these disadvantages:

- Requires Clang/libclang and native development headers.
- Makes builds depend on the locally installed header version.
- Expands the generated API beyond the high-level crate's actual needs.
- Makes application builds responsible for C/C++ binding-generation details.
- Does not prove compatibility with the native library loaded at runtime.

## Implemented Baseline

The current worktree contains the following initial refactor.

### Quote verification

#### High-level verification entry point

`sgx-dcap-quoteverify-rs` now provides:

```rust
pub fn verify_quote(
    quote: &[u8],
    quote_collateral: Option<&QuoteCollateral>,
    expiration_check_date: i64,
) -> Result<VerificationReport, QuoteVerificationError>
```

This API:

- Supports SGX and TDX through the unified native verification entry point.
- Negotiates the supplemental-data version and size.
- Owns aligned supplemental storage.
- Constructs `tee_supp_data_descriptor_t` internally.
- Does not let callers provide an independent pointer and buffer length.
- Uses the untrusted QVL path; QvE report authentication remains a separate
  advanced integration concern.

#### Rust-facing results

The new API returns:

- `VerificationReport`
- `VerificationStatus`
- `SupplementalData`
- `QuoteVerificationError`

`VerificationStatus` translates known native results into Rust variants and
retains unknown future values as `Unknown(u32)`.

`VerificationReport` keeps operation completion separate from policy
acceptance. Callers must evaluate:

- Verification status.
- Collateral expiration.
- Supplemental information.
- Their own attestation policy.

Raw result access remains available for migration and advanced interoperability.

#### Supplemental-data safety

The legacy SGX and TDX wrappers now reject:

- A nonzero size with no output buffer.
- A size larger than the referenced Rust allocation.

The high-level API derives the descriptor size from owned storage and rejects
runtime layouts larger than the supported Rust structure.

#### Checked ABI lengths

Quote and collateral buffer lengths are checked before conversion from
`usize` to native `u32`. Oversized values return
`SGX_QL_ERROR_INVALID_PARAMETER` instead of truncating.

#### Native collateral cleanup

Collateral returned by `tee_qv_get_collateral` is immediately placed behind an
RAII guard. The native deallocator is now invoked on normal errors and Rust
unwinding paths.

The copied `QuoteCollateral` does not retain native pointers after conversion.

### TD quote logic

`td-ql-logic-rs` now provides an owning:

```rust
pub struct TeeAttContext { /* private */ }
```

The handle:

- Stores a non-null native context pointer.
- Calls `tee_att_free_context` exactly once from `Drop`.
- Is not cloneable.
- Is intentionally neither `Send` nor `Sync`.
- Exposes context operations as methods.
- Uses `&mut self` to prevent overlapping safe operations.
- Supports explicit `into_raw` ownership transfer.
- Supports unsafe `from_raw` ownership adoption.

Safe methods cover:

- Context creation.
- Quote initialization.
- Quote generation.
- Key-ID retrieval.
- Platform-information retrieval.
- Path configuration.

Logging registration remains unsafe because the native callback API has no
userdata argument and its lifetime, replacement, unregistration, threading,
and unload guarantees are not sufficient for a scoped Rust closure API.

The original raw functions remain available as compatibility and advanced
interoperability APIs.

### Binding consumption

Ordinary `sgx-dcap-quoteverify-sys` builds now copy reviewed packaged bindings
instead of invoking bindgen.

Binding regeneration remains an explicit maintainer operation:

```sh
DCAP_QV_UPDATE_DOCSRS_BINDINGS=1 cargo build \
  --manifest-path \
  QuoteVerification/dcap_quoteverify/sgx-dcap-quoteverify-sys/Cargo.toml
```

The package-verification path regenerates bindings and compares them with the
packaged files to detect stale release artifacts.

The high-level quote-verification crate and sample use local path dependencies
with version constraints, ensuring repository builds validate the local sys
crate rather than an already published version.

### Documentation and sample

The quote-verification README documents the high-level QVL API. The Rust quote
verification sample uses `verify_quote` for the untrusted verification path
and no longer constructs a supplemental descriptor there.

Changelogs describe the new API, safety checks, RAII cleanup, and packaged
binding behavior.

## Target Architecture

### Layer 1: generated sys crates

The sys crates should contain only:

- Generated C ABI declarations.
- Required linking directives.
- Binding provenance.
- Minimal target and native-library discovery.

They should not contain application policy, owned abstractions, or safe
wrappers.

Generated bindings should:

- Be produced from a controlled supported header version.
- Be reviewed and packaged.
- Use integer newtypes for values returned by native libraries when unknown
  future values are possible.
- Rustify only input-only enums whose values are constructed by Rust.
- Be allowlisted to the declarations required by the high-level crate.
- Be regenerated explicitly by maintainers, never implicitly by applications.

### Layer 2: private FFI adapters

Each high-level crate should have a private adapter layer responsible for:

- Checked integer conversions.
- Raw pointer construction.
- Native descriptor construction.
- Temporary borrowed ABI views.
- Native allocation guards.
- Native error-code translation.
- Packed structure and union access.
- Bounded C-string parsing.

All `unsafe` operations should be concentrated in this layer and documented
with the native contract they rely on.

### Layer 3: Rust domain API

Normal callers should see:

- Borrowed input byte slices.
- Owned output data.
- Rust errors implementing `Display` and `Error`.
- Typed verification statuses.
- RAII context handles.
- Explicit configuration objects.
- No raw pointers.
- No independent buffer sizes.
- No anonymous bindgen unions.
- No native deallocation calls.

### Layer 4: advanced interoperability

Raw interoperability should be isolated behind one of:

- An explicitly named `raw` module.
- `as_raw` accessors.
- `into_raw` ownership transfer.
- Documented unsafe `from_raw` adoption.

These APIs should not appear in introductory documentation or normal examples.

## Recommended Public API Direction

### Quote collateral

`QuoteCollateral` should evolve from public mutable `Vec<c_char>` fields to
private owned fields.

Recommended access:

- Byte accessors for all fields.
- Text accessors only for fields whose encoding and termination have been
  validated.
- Explicit representation for PEM/DER CRLs.
- A checked constructor or builder for externally supplied collateral.
- Private conversion to a lifetime-bound native collateral view.

Do not convert all collateral fields to UTF-8 strings. CRLs may be binary DER.

The public unsafe `from_raw` constructor should ultimately move to an advanced
raw interoperability surface. A safe `TryFrom` is not a valid replacement
because pointer validity cannot be checked from a raw address.

### Verification configuration

Introduce a small `VerifyOptions` once more optional behavior is added:

```rust
pub struct VerifyOptions<'a> {
    pub expiration_check_date: i64,
    pub collateral: CollateralSource<'a>,
    pub supplemental_data: SupplementalDataRequest,
}
```

Avoid a builder until enough optional fields justify one.

Collateral selection should be explicit:

- Use caller-provided collateral.
- Ask the native provider to retrieve collateral.
- Optionally disallow network/provider retrieval.

Do not silently fall back from supplied or fetched collateral after an error.

Process-wide QvE loading policy should be initialized through
`initialize_enclave_load_policy`. The first caller performs native
initialization and caches its success or failure. Later callers requesting the
same policy receive the cached result; callers requesting another policy
receive an explicit conflict error.

### QVL and QvE separation

The simple high-level `verify_quote` operation should remain an untrusted QVL
operation.

QvE verification should use a distinct API that makes the extra trust steps
visible. Producing a QvE report does not authenticate it. The relying enclave
must verify the report and QvE identity before treating the result as trusted.

Suggested naming:

- `verify_quote` or `verify_quote_with_qvl`
- `verify_quote_with_qve`
- `QveEvidence`

Do not return a misleading `trusted: bool`.

### TD context configuration

Keep `TeeAttContext` non-cloneable and `!Send`/`!Sync` until the complete native
threading contract is established.

Distinguish:

- Context-local paths.
- Process-global PCE or provider configuration.

A method on a context must not imply isolation if the native implementation
changes global state.

### Logging callback

Do not provide a safe closure-based callback until all of the following are
defined:

- Callback ownership and lifetime.
- Registration replacement behavior.
- Unregistration behavior.
- In-flight callback quiescence.
- Threading and reentrancy.
- Native library unload behavior.
- Panic containment at the FFI boundary.

If the native API cannot provide these guarantees, retain a documented unsafe
function accepting an FFI-compatible static callback.

## Actionable Work Items

### Phase 1: safety baseline

- [x] Remove the safe raw collateral `From` conversion.
- [x] Mark legacy raw TD context operations unsafe.
- [x] Reject supplemental sizes larger than the Rust allocation.
- [x] Reject nonzero supplemental sizes without an output buffer.
- [x] Check quote and collateral lengths before `u32` conversion.
- [x] Add RAII cleanup for native collateral.
- [x] Add an owning TD context with `Drop`.
- [ ] Add regression coverage using a mock native layer that proves an
      oversized supplemental size never reaches FFI.
- [ ] Add a mock deallocator test proving collateral is freed exactly once on
      success, conversion failure, and unwind.

### Phase 2: complete the Rust-native quote-verification API

- [x] Add a safe unified QVL `verify_quote` entry point.
- [x] Add owned verification and supplemental-data results.
- [x] Translate verification results into a forward-compatible Rust enum.
- [x] Wrap high-level native errors in a Rust error type.
- [x] Add a fallible, process-wide one-time QvE loading-policy initializer.
- [ ] Make `QuoteCollateral` fields private.
- [ ] Add checked collateral constructors and byte-oriented accessors.
- [ ] Validate text termination and encoding only where required by the native
      contract.
- [ ] Represent CRL encoding explicitly without assuming UTF-8.
- [ ] Move public raw collateral conversion into a dedicated advanced module.
- [ ] Add typed supplemental accessors needed by attestation-policy code.
- [ ] Decide whether unsupported supplemental layouts return a dedicated Rust
      error or an opaque versioned byte representation.
- [ ] Add `VerifyOptions` and explicit collateral-source selection.
- [ ] Add a separate QvE evidence API and document enclave-side
      authentication requirements.

### Phase 3: complete TD context encapsulation

- [x] Add non-cloneable `TeeAttContext`.
- [x] Release the native context from `Drop`.
- [x] Expose quote operations as methods using `&mut self`.
- [x] Keep logging callback registration unsafe.
- [x] Provide explicit raw ownership transfer and adoption.
- [ ] Introduce fixed-size or validated TD report input types.
- [ ] Add Rust-facing key-ID, target-info, and platform-info wrappers so normal
      callers do not depend on bindgen layouts.
- [ ] Separate context-local and process-global path configuration.
- [ ] Audit all native mutable state before considering `Send`.
- [ ] Document whether multiple independent contexts can be used concurrently.
- [ ] Define callback unregister/quiescence behavior before designing a safe
      callback abstraction.
- [ ] Deprecate free functions that accept raw contexts after callers migrate.

### Phase 4: binding and build isolation

- [x] Use packaged quote-verification bindings for ordinary builds.
- [x] Preserve explicit release-time regeneration and stale-binding checks.
- [x] Record binding provenance.
- [ ] Make bindgen an optional maintainer-only build dependency so ordinary
      consumers do not compile the bindgen dependency graph.
- [ ] Add bindgen allowlists for the required quote-verification declarations.
- [ ] Apply packaged bindings and integer-newtype returned enums to
      `td-ql-logic-sys`.
- [ ] Define supported Rust targets for each packaged binding artifact.
- [ ] Add compile-time layout assertions for ABI structures used by the
      high-level wrappers.
- [ ] Add an explicit runtime/native-version compatibility policy.
- [ ] Add CI jobs for consumer, regeneration, package verification, and
      docs.rs-style builds.

### Phase 5: migration and cleanup

- [x] Update the untrusted Rust quote-verification sample.
- [x] Document the high-level QVL entry point.
- [ ] Add a `#![forbid(unsafe_code)]` consumer example using only the high-level
      crate.
- [ ] Add migration documentation from `tee_verify_quote` to `verify_quote`.
- [ ] Add migration documentation from raw TD context functions to
      `TeeAttContext`.
- [ ] Mark legacy C-shaped functions deprecated after equivalent high-level
      functionality exists.
- [ ] Remove deprecated APIs in the next planned breaking release.
- [ ] Stop reexporting bindgen types from the high-level crates in that
      breaking release.

## Test Plan

### Unit tests

- Supplemental buffer pointer/size consistency.
- Oversized quote and collateral lengths.
- Unknown verification-result preservation.
- Supplemental version decoding.
- Bounded advisory-list parsing without a trailing NUL.
- Collateral field validation.
- Error-code translation.

### Mock FFI tests

- No FFI call after Rust-side validation failure.
- Correct pointer/length pairs for every collateral field.
- Exactly-once native deallocation.
- Cleanup during conversion errors and unwind.
- Correct supplemental descriptor size and alignment.
- TD context destruction exactly once.
- No method call after ownership transfer with `into_raw`.

### Compile-time tests

- Safe examples compile under `#![forbid(unsafe_code)]`.
- `TeeAttContext` is not `Clone`, `Send`, or `Sync`.
- Raw ownership adoption requires `unsafe`.
- Borrowed native views cannot outlive their Rust owners.

### Integration tests

- SGX quote verification with native collateral retrieval.
- SGX quote verification with supplied collateral.
- TDX quote verification.
- Unsupported supplemental-data version or size.
- Native library newer than the packaged binding version returning unknown
  result/error codes.
- TD quote initialization and generation on supported hardware.

### Build and packaging tests

- Ordinary consumer build without Clang and native headers.
- Maintainer binding-regeneration build.
- Stale packaged-binding rejection.
- `cargo package` verification.
- docs.rs-style build without native libraries.
- Supported target matrix.

## Compatibility and Release Strategy

### Non-breaking release

Ship the new high-level APIs while retaining the raw and C-shaped functions.
Update samples and documentation to prefer the new APIs.

Safety checks in previously safe functions must not wait for a breaking
release. Reject invalid pointer/size combinations immediately.

### Deprecation release

After equivalent high-level coverage exists:

- Deprecate legacy SGX/TDX verification functions that expose independent
  output lengths.
- Deprecate raw TD context free functions for normal callers.
- Deprecate high-level reexports of sys types.

### Breaking release

- Make collateral fields private.
- Move raw interoperability to a dedicated module.
- Remove deprecated C-shaped APIs.
- Stop reexporting bindgen types from high-level crate roots.
- Publish a migration guide and update all repository consumers atomically.

## Acceptance Criteria

The refactor is complete when:

1. A QVL consumer can retrieve collateral and verify SGX or TDX quotes with
   `#![forbid(unsafe_code)]`.
2. A TD quote-generation consumer does not handle a raw context pointer or call
   a manual free function.
3. Normal high-level examples do not import sys crates.
4. No safe API accepts an unchecked raw pointer or an independent length for a
   borrowed output allocation.
5. Every native allocation is represented by an RAII guard immediately after
   acquisition.
6. Unknown native result and error codes remain representable.
7. Ordinary consumer builds do not invoke bindgen or require native headers.
8. Packaged binding provenance and stale-binding checks are enforced.
9. QVL completion, attestation-policy acceptance, and QvE authentication are
   clearly separate concepts in the API and documentation.
10. The legacy surfaces have a documented deprecation and removal schedule.

## Known Constraints

- Packaged bindings remove consumer-side code generation but do not remove the
  requirement for a compatible native runtime library.
- Packaged bindings and a pinned bindgen version do not independently prove
  runtime ABI compatibility.
- Process-global native path and policy configuration cannot be made
  instance-local by wrapping it in a Rust object.
- Wrapper-level locking cannot coordinate callers that bypass the wrapper and
  call the sys or native API directly.
- QvE evidence is not trusted until authenticated by the relying enclave.
- Hardware-dependent integration tests require suitable SGX or TDX
  environments and should be separated from deterministic unit and mock tests.
