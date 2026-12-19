// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckInspectedPeerKeyValidate =
    fn(InspectedPeerKey, &dyn PeerKeyValidator) -> Result<ValidatedPeerKey, ContainerError>;
const _: CheckInspectedPeerKeyValidate = InspectedPeerKey::validate;
const _: fn(&ValidatedPeerKey) -> &InspectedPeerKey = ValidatedPeerKey::public_view;
