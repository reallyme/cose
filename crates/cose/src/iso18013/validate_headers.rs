// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::sign1::validate_x5chain_value;
use crate::CoseError;
use ciborium::value::Value;

use super::Iso18013SignatureAlgorithm;

const ALGORITHM_LABEL: i64 = 1;
const CRITICAL_LABEL: i64 = 2;
const CONTENT_TYPE_LABEL: i64 = 3;
const KEY_ID_LABEL: i64 = 4;
const X5CHAIN_LABEL: i64 = 33;
const IV_LABEL: i64 = 5;
const PARTIAL_IV_LABEL: i64 = 6;
const COUNTER_SIGNATURE_LABELS: [i64; 4] = [7, 9, 11, 12];
type HeaderEntry = (Value, Value);

pub(super) fn validate<'a>(
    protected: &'a [HeaderEntry],
    unprotected: &[HeaderEntry],
) -> Result<(Iso18013SignatureAlgorithm, Option<&'a [u8]>), CoseError> {
    for (label, _) in protected {
        validate_label(label)?;
        if unprotected.iter().any(|(other, _)| label == other) {
            return Err(CoseError::DuplicateMapLabel);
        }
    }
    let mut algorithm = None;
    let mut kid = None;
    for (label, value) in protected {
        if integer_label(label) == Some(CRITICAL_LABEL) {
            validate_critical_algorithm(value, protected)?;
        } else {
            validate_value(label, value)?;
        }
        match integer_label(label) {
            Some(ALGORITHM_LABEL) => {
                let Value::Integer(identifier) = value else {
                    return Err(CoseError::UnsupportedAlgorithm);
                };
                let identifier =
                    i64::try_from(*identifier).map_err(|_| CoseError::UnsupportedAlgorithm)?;
                let selected = Iso18013SignatureAlgorithm::from_identifier(identifier)?;
                // Recognition is shared with modern COSE. This entrypoint still
                // authorizes only the original ISO registrations, before any provider.
                if !selected.is_iso() {
                    return Err(CoseError::UnsupportedAlgorithm);
                }
                algorithm = Some(selected);
            }
            Some(KEY_ID_LABEL) => {
                let Value::Bytes(bytes) = value else {
                    return Err(CoseError::InvalidFormat);
                };
                kid = Some(bytes.as_slice());
            }
            _ => {}
        }
    }
    for (label, value) in unprotected {
        validate_label(label)?;
        if integer_label(label) == Some(ALGORITHM_LABEL) {
            return Err(CoseError::UnprotectedHeaderNotAllowed);
        }
        validate_value(label, value)?;
    }
    Ok((algorithm.ok_or(CoseError::UnsupportedAlgorithm)?, kid))
}

fn validate_label(label: &Value) -> Result<(), CoseError> {
    match label {
        Value::Integer(_) => Ok(()),
        Value::Text(_) => Ok(()),
        _ => Err(CoseError::InvalidFormat),
    }
}

fn integer_label(label: &Value) -> Option<i64> {
    match label {
        Value::Integer(integer) => i64::try_from(*integer).ok(),
        _ => None,
    }
}

fn validate_value(label: &Value, value: &Value) -> Result<(), CoseError> {
    match integer_label(label) {
        Some(CRITICAL_LABEL) => Err(CoseError::UnsupportedCriticalHeader),
        Some(CONTENT_TYPE_LABEL) => validate_content_type(value),
        Some(KEY_ID_LABEL) if !matches!(value, Value::Bytes(_)) => Err(CoseError::InvalidFormat),
        Some(IV_LABEL | PARTIAL_IV_LABEL) => Err(CoseError::InvalidFormat),
        Some(label) if COUNTER_SIGNATURE_LABELS.contains(&label) => Err(CoseError::InvalidFormat),
        Some(X5CHAIN_LABEL) => {
            // The shared validator borrows the existing wipe tree; certificate
            // trust is not a consequence of successful signature verification.
            validate_x5chain_value(value)
        }
        _ => Ok(()),
    }
}

fn validate_content_type(value: &Value) -> Result<(), CoseError> {
    match value {
        Value::Integer(integer) if u64::try_from(*integer).is_ok() => Ok(()),
        Value::Text(text) if crate::limits::valid_media_type(text) => Ok(()),
        _ => Err(CoseError::InvalidFormat),
    }
}

// Only algorithm selection has processing semantics on this verifier. An
// opaque extension is not understood merely because its bytes are retained.
fn validate_critical_algorithm(value: &Value, protected: &[HeaderEntry]) -> Result<(), CoseError> {
    let Value::Array(labels) = value else {
        return Err(CoseError::UnsupportedCriticalHeader);
    };
    if labels.len() != 1
        || labels.first().and_then(integer_label) != Some(ALGORITHM_LABEL)
        || !protected
            .iter()
            .any(|(label, _)| integer_label(label) == Some(ALGORITHM_LABEL))
    {
        return Err(CoseError::UnsupportedCriticalHeader);
    }
    Ok(())
}
