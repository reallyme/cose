// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::convert::{
    build_validated_public_cose_key, encode_cose_key, extract_cose_key_public, CoseKeyBytesOutput,
    CoseKeyRefInput,
};
use super::profile::{algorithm_for_cose_key, cose_key_signature_algorithm};
use crate::failure::CoseFailure;

pub(crate) fn encode_cose_key_public(
    input: CoseKeyRefInput<'_>,
) -> Result<CoseKeyBytesOutput, CoseFailure> {
    let algorithm = algorithm_for_cose_key(input.key())?;
    let registration = cose_key_signature_algorithm(input.key())?;
    let has_algorithm = input.key().inner().alg.is_some();
    let public = extract_cose_key_public(input)?.into_zeroizing();
    // Reconstruct from validated public material, never clone an input map.
    // An extension named "d" is as opaque as any other unknown parameter and
    // must not enter an encoding advertised as a public identity projection.
    let mut projected = build_validated_public_cose_key(algorithm, registration, &public)?;
    if !has_algorithm {
        // Constructors choose modern defaults; projection must not add an
        // algorithm restriction that was absent from the received key.
        projected.inner_mut().alg = None;
    }
    encode_cose_key(CoseKeyRefInput::new(&projected))
}
