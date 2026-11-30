# Rust and Native DCAP ABI Compatibility Plan

## Scope

This plan defines how the Rust wrappers can detect and prevent incompatible
combinations of generated Rust bindings and installed DCAP native libraries.

It applies primarily to:

- `libsgx_dcap_quoteverify`
- `libsgx_tdx_logic`
- `intel-tee-quote-verification-sys`
- `intel-tee-quote-verification-rs`
- `td-ql-logic-sys`
- `td-ql-logic-rs`

Although the native implementations are written in C++, the exported headers
use `extern "C"`. The compatibility boundary is therefore the exported **C
ABI**, not the compiler-specific C++ ABI.

## Problem

Generated Rust bindings describe the headers available when the bindings were
generated. They do not prove that the native shared library loaded at runtime:

- Implements the same ABI.
- Uses compatible structure layouts.
- Supports the same result and error values.
- Implements the same ownership rules.
- Supports the same supplemental-data format.
- Provides every symbol expected by Rust.

Packaged bindings improve reproducibility and remove consumer-side code
generation, but they make an explicit native compatibility policy even more
important. A Rust crate may be built from one DCAP release and later run
against a different native-library release installed by the operating system.

## Existing Protections

### C ABI boundary

The public quote-verification header wraps exported declarations in
`extern "C"`. This avoids C++ name mangling and most compiler-specific C++ ABI
concerns.

It does not, by itself, version:

- Function signatures.
- Structure layouts.
- Enum or status-code sets.
- Ownership rules.
- Behavioral contracts.

### Shared-library SONAMEs

The QVL and TD quote-logic build systems assign major-version SONAMEs.

This can prevent loading a library with a different ABI major, but only if:

- Every incompatible ABI change increments the SONAME major.
- Packaging preserves the SONAME and symlink relationships.
- Rust links to the intended SONAME rather than an unversioned replacement.
- Compatible and incompatible changes are classified consistently.

### Linker export scripts

Both native libraries use linker scripts to restrict their exported symbols.

The current scripts list global symbols but do not assign named ELF symbol
versions. Export control prevents accidental symbol exposure but does not
express which version of an exported function Rust expects.

### Supplemental-data version query

QVL provides `tee_get_supplemental_data_version_and_size`.

This describes one output format. It does not establish compatibility of the
entire native API, and a matching or smaller structure size does not prove
matching field offsets, alignment, semantics, or ownership rules.

### Binding provenance

The quote-verification sys crate records the native development package used
to generate its packaged bindings.

This is useful for diagnostics and release auditing. It does not identify or
validate the native library loaded at runtime.

## Objectives

1. Detect incompatible native libraries before layout-sensitive operations.
2. Permit newer compatible native libraries without requiring exact DCAP
   release equality.
3. Reject incompatible ABI majors with a descriptive Rust error.
4. Negotiate independently evolving data formats explicitly.
5. Preserve unknown future status and result codes without Rust undefined
   behavior.
6. Keep ownership, lifetime, threading, and callback rules in the ABI contract.
7. Support a controlled migration from older libraries without version-query
   symbols.
8. Enforce the policy through native ABI CI and Rust integration tests.

## Version Model

Use separate identifiers for separate compatibility concerns.

| Identifier | Purpose |
|---|---|
| DCAP release version | Product support, diagnostics, packaging and security updates |
| Native ABI major | Binary compatibility of exported functions and types |
| Native ABI minor | Backward-compatible API or capability additions |
| Data-format version | Supplemental data, collateral, tokens or other evolving payloads |

### ABI major

Increment the ABI major when an existing binary contract becomes incompatible,
including:

- Changing an exported function signature.
- Removing or renaming an exported symbol.
- Changing an existing public structure's size, alignment, field offset or
  field meaning incompatibly.
- Changing ownership or deallocation requirements incompatibly.
- Changing callback lifetime or calling conventions incompatibly.
- Changing threading guarantees in a way that invalidates existing callers.

An ABI-major change must also change the shared-library SONAME major.

### ABI minor

Increment the ABI minor for backward-compatible additions, including:

- Adding a new exported function.
- Adding an optional capability.
- Adding a new independently versioned structure.
- Supporting an additional data-format version.
- Adding a status value when returned values use integer-compatible newtypes.

Existing symbols and structures must retain their ABI and behavior within the
same ABI major.

### Data-format version

Data formats should evolve independently of the library ABI when possible.

Examples include:

- Supplemental quote-verification data.
- Collateral representation.
- Verification or appraisal tokens.
- Platform information.

A newer native library may support additional data formats without changing
its ABI major.

## Native ABI Query

Add one minimal, permanently stable query to each native library.

Illustrative declarations:

```c
typedef struct tee_abi_info_v1 {
    uint32_t abi_major;
    uint32_t abi_minor;
    uint32_t release_major;
    uint32_t release_minor;
    uint32_t release_patch;
    uint32_t capability_word_count;
    uint64_t capabilities[4];
} tee_abi_info_v1;

quote3_error_t tee_qv_get_abi_info(
    uint32_t info_version,
    uint32_t info_size,
    void *info);

tee_att_error_t tee_att_get_abi_info(
    uint32_t info_version,
    uint32_t info_size,
    void *info);
```

The exact names and fields require architecture approval. The important
requirement is a permanently stable query protocol.

### Query contract

The native contract must specify that:

- Version 1 of the query result never changes.
- `info_version` identifies the requested result structure.
- `info_size` is validated before any output write.
- Unsupported query versions return a defined error.
- Insufficient output capacity returns a defined error.
- A null output pointer is rejected unless a documented size-query mode exists.
- No bytes beyond `info_size` are written.
- The function does not load an enclave, contact PCCS, retrieve collateral, or
  require a valid quote.
- The function reports information about the library exporting that function.
- Calling the query is safe during process initialization.
- The result is stable for the lifetime of the loaded library.

### Rust compatibility rule

The Rust wrapper should declare:

- Required ABI major.
- Minimum ABI minor.
- Required capabilities for each optional operation.
- Supported data-format versions.

Compatibility is evaluated as:

```text
runtime ABI major != required ABI major
    => reject as incompatible

runtime ABI minor < minimum required ABI minor
    => reject as too old

required capability is missing
    => reject that feature or return an explicit unsupported error

otherwise
    => allow the operation
```

Do not require an exact DCAP release match when ABI and capabilities are
compatible. Exact release matching would unnecessarily block compatible
security and maintenance updates.

## Feature Capabilities

ABI minor alone can become difficult to use when optional features evolve on
different branches. Include capability bits for independently detectable
features.

Potential capabilities include:

- Unified SGX/TDX quote verification.
- Supplemental-data format negotiation.
- QvE verification support.
- Collateral retrieval.
- Verification token generation.
- Appraisal operations.
- TD quote migration-history support.
- Safe callback unregistration.
- Explicit process-global path configuration.

Capability definitions must be append-only. Once assigned, a bit must never be
reused with different semantics.

## Structure Evolution

### Prefer opaque handles

Opaque handles minimize shared structure-layout contracts.

For TD quote logic:

```c
typedef struct tee_att_context tee_att_context;
```

Rust should hold only the opaque pointer and use exported operations plus the
matching native destructor.

Complex native results may also use:

```text
native allocation
    -> opaque result handle
    -> bounded accessors
    -> native free
```

Rust can copy accessor output into owned Rust values before releasing the
handle.

### Frozen versioned structures

When a structure must cross the ABI directly, prefer a frozen name:

```c
typedef struct tee_qv_result_v1 {
    uint32_t struct_version;
    uint32_t struct_size;
    /* frozen v1 fields */
} tee_qv_result_v1;
```

Do not modify `tee_qv_result_v1` after release. Introduce
`tee_qv_result_v2` for incompatible layout changes.

### Size-tagged append-only structures

An append-only structure can be used when strict rules are defined:

- Caller sets the structure version and buffer size.
- Callee validates both fields.
- Callee writes no more than the caller-provided size.
- Existing field offsets never change.
- New fields are appended.
- Missing tail fields have documented defaults.
- Reserved fields must be zero on input.
- Alignment remains stable.

Size-tagging alone is not sufficient if fields may be reordered or their
semantics changed.

### Fixed-width ABI types

New ABI entry points should prefer:

- `uint8_t`, `uint16_t`, `uint32_t`, `uint64_t`
- `int32_t`, `int64_t`

Avoid platform-dependent types where unnecessary:

- `long`
- `unsigned long`
- `size_t`
- `time_t`
- C++ `bool`

Existing functions must remain unchanged within their ABI major. Introduce new
versioned entry points rather than modifying their signatures.

## Supplemental-Data Negotiation

The current version-and-size query should evolve into an explicit format
contract.

Illustrative API:

```c
typedef struct tee_data_layout_v1 {
    uint32_t format_major;
    uint32_t format_minor;
    uint32_t required_size;
    uint32_t required_alignment;
} tee_data_layout_v1;

quote3_error_t tee_qv_get_supplemental_layout(
    uint32_t requested_major,
    tee_data_layout_v1 *layout);
```

The Rust wrapper should:

1. Request a format it understands.
2. Verify the returned major version.
3. Allocate the required size with the required alignment.
4. Construct the native descriptor internally.
5. Decode only fields defined by the negotiated format.
6. Return an explicit unsupported-format error when negotiation fails.

Do not treat:

```text
native required size <= Rust structure size
```

as proof of compatibility. Size does not establish:

- Alignment.
- Field offsets.
- Union interpretation.
- Field semantics.
- String termination.
- Ownership.

## Result and Error Codes

Values returned by the native library should cross FFI as integer-compatible
newtypes rather than closed Rust enums.

This allows a newer native library to return a new code without materializing
an invalid Rust enum discriminant.

The high-level Rust layer should translate:

```rust
KnownNativeCode => KnownRustVariant
UnknownNativeCode(value) => RustVariant::Unknown(value)
```

Input-only enums may remain closed if Rust constructs only values known to the
native ABI.

## Dynamic Loading and Symbol Availability

### Direct linking

Directly referencing a new ABI-query symbol causes process loading to fail when
the installed native library does not export it. Rust code cannot convert that
failure into a normal compatibility error because execution never reaches the
check.

Direct linking is appropriate when the project intentionally raises the
minimum supported native release.

### Optional symbol lookup

To support older installed libraries while introducing negotiation, load the
query symbol optionally through the platform loader.

The wrapper can then report:

- ABI query supported and compatible.
- ABI query supported but incompatible.
- ABI query unavailable because the library predates negotiation.

If operations are dynamically resolved, the ABI query and all subsequent
symbols must come from the same retained library handle. Do not query one
library and invoke another library found through a different search path.

### Missing query policy

Choose one explicit policy:

| Policy | Behavior |
|---|---|
| New minimum native release | Missing query is unsupported; loading or initialization fails |
| Optional negotiation | Return an explicit `AbiNegotiationUnavailable` error |
| Documented legacy mode | Permit only a tested legacy release range with reduced guarantees |

Do not silently treat a missing query as compatible.

## SONAME and Symbol Versioning

### SONAME policy

Native build and packaging rules should enforce:

- Incompatible ABI change means new SONAME major.
- Backward-compatible additions retain the SONAME major.
- Packages preserve versioned library files and symlinks.
- Rust documents the supported SONAME major.

### ELF symbol versions

Linux builds may additionally assign named symbol versions:

```text
DCAP_QVL_1.0 {
    global:
        sgx_qv_verify_quote;
        tee_verify_quote;
};

DCAP_QVL_1.1 {
    global:
        tee_qv_get_abi_info;
        tee_qv_get_supplemental_layout;
} DCAP_QVL_1.0;
```

Symbol versioning allows compatible old and new entry points to coexist and
can make accidental symbol replacement easier to detect.

It is platform-specific and should complement, not replace:

- SONAME policy.
- ABI negotiation.
- Capability detection.
- Versioned data formats.

## Rust Integration

### Initialization state

The high-level crate should initialize compatibility once and cache the
validated result:

```rust
pub struct NativeLibraryInfo {
    pub abi_major: u32,
    pub abi_minor: u32,
    pub release: NativeRelease,
    pub capabilities: NativeCapabilities,
}
```

An internal initialization routine should:

1. Resolve or call the ABI query.
2. Validate the ABI major and minimum minor.
3. Record capabilities.
4. Return a descriptive compatibility error.
5. Ensure operations use the same validated library instance.

### Rust error model

Add high-level errors such as:

```rust
pub enum CompatibilityError {
    AbiQueryUnavailable,
    AbiMajorMismatch {
        required: u32,
        found: u32,
    },
    AbiMinorTooOld {
        required: u32,
        found: u32,
    },
    MissingCapability {
        capability: NativeCapability,
    },
    UnsupportedDataFormat {
        requested: u32,
        found: u32,
    },
}
```

Include binding provenance and detected native release in diagnostics where
available.

### API behavior

Compatibility checks should run before:

- Constructing layout-sensitive descriptors.
- Passing Rust structures to native code.
- Reading native output structures.
- Registering callbacks.
- Adopting native allocations whose destructor contract may differ.

Do not repeat the native query for every operation unless the loading model
permits replacing the library at runtime.

## Ownership and Behavioral Compatibility

ABI compatibility is broader than field sizes.

The native contract must document:

- Who allocates and frees each object.
- Which deallocator matches each allocation.
- Whether null is permitted.
- Required alignment.
- Buffer initialization requirements.
- Whether calls retain input pointers.
- Whether callbacks may occur after the registering call returns.
- Callback threading and reentrancy.
- Whether handles are thread-safe.
- Whether operations mutate process-global state.
- Whether destruction waits for in-flight operations.

Changes to these rules may require an ABI-major increment even when binary
layouts remain unchanged.

## Implementation Plan

### Phase 1: define policy

- [ ] Assign ABI major/minor values to QVL and TD quote logic.
- [ ] Document which changes require ABI-major increments.
- [ ] Define the minimum ABI minor expected by each Rust release.
- [ ] Define capability-bit allocation and ownership.
- [ ] Define the relationship between DCAP release versions and ABI versions.
- [ ] Confirm SONAME major values match the intended ABI major.
- [ ] Document supported operating systems and target architectures.

### Phase 2: native ABI query

- [ ] Add `tee_qv_get_abi_info` to the quote-verification header.
- [ ] Add `tee_att_get_abi_info` to the TD quote-logic header.
- [ ] Implement both queries without external side effects.
- [ ] Validate version, pointer and size before output writes.
- [ ] Add the symbols to Linux export scripts.
- [ ] Add the symbols to Windows exports where applicable.
- [ ] Add native unit tests for null, undersized and unsupported requests.
- [ ] Document each query as a permanently stable bootstrap API.

### Phase 3: Rust compatibility checks

- [ ] Generate bindings for the new query structures and symbols.
- [ ] Add Rust constants for required ABI major and minimum minor.
- [ ] Add compatibility and capability error types.
- [ ] Query compatibility before layout-sensitive operations.
- [ ] Cache detected library information.
- [ ] Expose diagnostic native-library information through a safe read-only API.
- [ ] Include packaged-binding provenance in mismatch diagnostics.
- [ ] Define behavior when query symbols are absent.

### Phase 4: data-format negotiation

- [ ] Define explicit supplemental-data layout versions.
- [ ] Add required size and alignment to layout negotiation.
- [ ] Allow Rust to request a format it understands.
- [ ] Reject incompatible formats before verification.
- [ ] Define versioning for collateral and verification tokens.
- [ ] Add typed Rust decoders per supported format.
- [ ] Stop treating compatible size as proof of compatible layout.

### Phase 5: reduce shared layouts

- [ ] Keep TD context internals fully opaque.
- [ ] Review every bindgen structure exposed by high-level crates.
- [ ] Replace complex shared output structures with opaque handles or frozen
      versioned structures.
- [ ] Add bounded native accessors where direct structure sharing is not
      necessary.
- [ ] Move all remaining raw layouts into advanced interoperability modules.

### Phase 6: SONAME and symbol enforcement

- [ ] Verify incompatible historical changes correspond to SONAME-major
      changes.
- [ ] Add a release checklist requiring ABI-change classification.
- [ ] Add named ELF symbol versions if supported by the platform strategy.
- [ ] Verify package metadata expresses compatible native-library ranges.
- [ ] Test loader behavior with multiple installed native versions.

### Phase 7: CI compatibility matrix

- [ ] Build current Rust against the minimum supported native release.
- [ ] Run current Rust against newer compatible native releases.
- [ ] Run an older supported Rust wrapper against the current native library.
- [ ] Verify incompatible ABI-major libraries are rejected.
- [ ] Verify too-old ABI-minor libraries are rejected.
- [ ] Verify absent capabilities produce feature-specific errors.
- [ ] Verify missing query symbols follow the documented legacy policy.
- [ ] Verify unknown native error and result codes remain safe.
- [ ] Verify unsupported supplemental formats are rejected before FFI output.
- [ ] Verify packaged bindings match their declared native ABI.

## Native ABI CI Tools

Use native ABI analysis in addition to behavioral tests.

Candidate tools include:

- `libabigail` / `abidiff`
- `abi-compliance-checker`
- Exported-symbol snapshots
- Structure size/alignment/offset assertions

CI should compare each release candidate against the latest release with the
same ABI major.

The release must fail if:

- An existing symbol disappears.
- An existing function signature changes.
- A frozen public structure changes.
- A symbol changes version unexpectedly.
- An incompatible change is made without an ABI-major and SONAME-major bump.

ABI tools cannot validate behavioral contracts such as ownership or callback
lifetime. Those require tests and review.

## Compatibility Test Matrix

| Rust bindings | Native library | Expected behavior |
|---|---|---|
| Current | Minimum supported ABI minor | Operates successfully |
| Current | Newer minor, same major | Operates; unknown optional features ignored |
| Current | Older minor than required | Descriptive initialization error |
| Current | Different ABI major | Descriptive incompatibility error |
| Current | No query symbol | Follows explicit legacy policy |
| Older supported Rust | Current native, same major | Existing operations remain compatible |
| Current | New supplemental format only | Explicit unsupported-format error |
| Current | New unknown status code | Preserved as an unknown Rust value |

## Rollout Strategy

### Option A: require a new native minimum

Ship Rust ABI negotiation only with a native release that exports the new
query. Raise the minimum native dependency accordingly.

Advantages:

- Simple implementation.
- Strong compatibility guarantee.
- No legacy heuristic.

Disadvantages:

- Existing deployments must upgrade native packages.
- Direct linking may fail before Rust can provide a friendly error.

### Option B: optional query with explicit legacy support

Resolve the query symbol optionally. If absent, allow only a documented set of
legacy SONAME/release combinations.

Advantages:

- Smoother migration.
- Rust can report descriptive errors.

Disadvantages:

- Dynamic-loading complexity.
- Legacy compatibility still depends on tested external metadata.
- Must ensure query and operations use the same library handle.

### Recommended rollout

1. Add query symbols in a native release without removing existing APIs.
2. Add Rust support that recognizes both negotiated and legacy runtimes.
3. Warn or document reduced guarantees for legacy mode.
4. After an agreed transition period, require ABI negotiation.
5. Remove legacy assumptions in the next planned breaking Rust release.

## Acceptance Criteria

The compatibility work is complete when:

1. QVL and TD quote logic expose permanently stable ABI queries.
2. ABI-major and ABI-minor evolution rules are documented and enforced.
3. Incompatible changes require matching SONAME-major changes.
4. Rust rejects mismatched ABI majors before layout-sensitive calls.
5. Rust rejects native ABI minors older than its minimum requirement.
6. Optional features are detected through append-only capabilities.
7. Supplemental data is negotiated by explicit format, size and alignment.
8. Unknown native result and error codes remain safely representable.
9. Missing ABI-query symbols follow a documented, tested migration policy.
10. CI compares native ABI surfaces within each ABI major.
11. CI exercises Rust/native cross-version combinations.
12. Diagnostics include required ABI, detected ABI, native release and binding
    provenance where available.

## Key Recommendations

1. Add stable ABI-query functions to QVL and TD quote logic.
2. Enforce ABI-major changes through SONAME-major changes.
3. Treat release, ABI and data-format versions as separate concepts.
4. Request supported supplemental formats explicitly instead of inferring
   compatibility from size.
5. Keep complex implementation state behind opaque handles.
6. Use fixed-width C types in new ABI entry points.
7. Preserve unknown returned values through integer-compatible Rust newtypes.
8. Define a deliberate policy for native libraries predating ABI negotiation.
9. Add native ABI comparison and Rust/native compatibility matrices to CI.
10. Document ownership and behavioral contracts as part of ABI compatibility,
    not merely structure layouts.

