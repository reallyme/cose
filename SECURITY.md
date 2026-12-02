# Security Policy

## Reporting a Vulnerability

Report suspected vulnerabilities privately through GitHub Security Advisories:
open the repository's **Security** tab and choose **Report a vulnerability**.
Do not open public issues or pull requests for suspected vulnerabilities.

Include the affected crate version, a description of the issue, and a
reproduction if available. Do not include exploit payloads targeting
third-party deployments.

## Supported Versions

Only the latest published versions of `reallyme-cose` and
`reallyme-cose-proto` receive security fixes.

## Scope

This policy covers the `reallyme-cose` and `reallyme-cose-proto` crates in this
repository. Issues in `reallyme-crypto`, `reallyme-codec`, or other dependencies
should be reported to their respective repositories.

## Memory ownership and dependency limits

COSE's sensitive message and result owners clear their retained storage on
clear, replacement and drop. Callers remain responsible for input buffers and
serialized copies. These owners cannot erase temporary copies made inside a
cryptographic provider or by the compiler.

With `reallyme-crypto` 0.5.1, affected elliptic-curve private-key operations
supplement owner-based cleanup by clearing bounded retired backend stack
storage and supported volatile native registers. The underlying `primefield`
0.14.0 encoders still lack intrinsic cleanup of some temporaries. Coverage
depends on the validated target, compiler and build profile; clearing the
returned owner alone does not erase backend copies.

Live caller frames, heap copies, ABI-preserved registers, WASM host registers
and process aborts remain outside that cleanup guarantee. Residual secret
copies may be accessible through a later process-memory disclosure or dump.
Signature verification uses public elliptic-curve keys and does not supply a
signing private key to those routines.

Deployments requiring every intermediate secret copy to be erased must assess
the selected cryptographic provider against that requirement; COSE does not
guarantee complete erasure of dependency or compiler temporaries.
