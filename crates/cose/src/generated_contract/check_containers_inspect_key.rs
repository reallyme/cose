// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckInspectPeerKey =
    fn(&[u8], PeerKeyUsage, OptionalKeyPolicy) -> Result<InspectedPeerKey, ContainerError>;
const _: CheckInspectPeerKey = self::inspect_peer_key;
