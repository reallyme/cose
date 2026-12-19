/* SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef REALLYME_COSE_FFI_H
#define REALLYME_COSE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { const uint8_t *data; size_t len; } rm_cose_input;
typedef struct { uint8_t *data; size_t capacity; } rm_cose_output;
/* Status is zero on success, otherwise a CoseErrorReason protobuf number. */
typedef struct { int32_t status; size_t written; } rm_cose_receipt;
/* Called at most once with the message-mode Sig_structure. Write the DER
 * signature for ES256 or the raw signature for ML-DSA and return its length. Neither buffer may outlive the call. */
typedef rm_cose_receipt (*rm_cose_signer)(void *, rm_cose_input, rm_cose_output);

int32_t rm_cose_abi_version(void);
/* Returns the positive signature registration or a negative CoseErrorReason. */
int32_t rm_cose_public_key_registration(rm_cose_input input);
/* CoseOperationRequest in, CoseOperationResult out. Disjoint buffers only.
 * Both request.len and output.capacity must not exceed 204800 bytes.
 * The additional verification restrictions are local to this adapter. */
rm_cose_receipt rm_cose_sign1_protobuf(bool require_untagged, bool require_low_s,
    rm_cose_input request, rm_cose_output output);
size_t rm_cose_sign1_max_payload(int32_t algorithm);
size_t rm_cose_sign1_max_aad(void);
size_t rm_cose_sign1_max_envelope(void);
/* Returns zero if the payload exceeds the signing limit. */
size_t rm_cose_sign1_capacity(int32_t algorithm, size_t payload_len);
/* A nonempty input must be readable for the call and disjoint from output.
 * Output capacity must not exceed rm_cose_sign1_max_envelope() (65536 bytes).
 * Output is caller-owned and unchanged on failure. Wipe it when done. */
rm_cose_receipt rm_cose_sign1_create(int32_t algorithm, rm_cose_input content, rm_cose_input aad,
    rm_cose_input public_key, rm_cose_input kid, bool tagged, rm_cose_signer callback,
    void *context, rm_cose_output output);
rm_cose_receipt rm_cose_sign1_verify(int32_t algorithm, rm_cose_input content, rm_cose_input aad,
    rm_cose_input public_key, rm_cose_input kid, bool require_untagged,
    bool require_low_s, rm_cose_output output);
/* Algorithm parameters are CoseSignatureAlgorithm protobuf selectors.
 * Output capacity must be exactly 32 bytes for rm_cose_derive_kid and
 * at most 72 bytes for rm_cose_es256_normalize_der. */
rm_cose_receipt rm_cose_derive_kid(int32_t algorithm, rm_cose_input input, rm_cose_output output);
rm_cose_receipt rm_cose_es256_normalize_der(rm_cose_input input, rm_cose_output output);

#endif
