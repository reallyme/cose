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

The published `reallyme-crypto` dependency graph includes `primefield` 0.14.0.
Some elliptic-curve encoding routines leave temporary copies unwiped. Those
copies can contain secret material during private-key or key-agreement
operations and may remain accessible through a later process-memory disclosure
or memory dump. Clearing the returned buffer does not clear these copies.
Signature verification uses public elliptic-curve keys and does not supply a
signing private key to those routines.

This release retains that dependency with a known memory-remanence limitation.
Deployments requiring every intermediate secret copy to be erased must assess
the selected cryptographic provider against that requirement; COSE does not
guarantee complete erasure of dependency or compiler temporaries.
