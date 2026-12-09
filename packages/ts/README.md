# @reallyme/cose

TypeScript bindings for the ReallyMe COSE protobuf contract, backed by the bundled
Rust WebAssembly implementation. Node.js 20.19 or later and browsers with
WebAssembly are supported. Operations that require entropy use the runtime's
cryptographic random source.

```sh
npm install @reallyme/cose
```

```ts
import { readFile } from "node:fs/promises";
import { create, createCose } from "@reallyme/cose";
import { CoseOperationRequestSchema } from "@reallyme/cose/proto";

const bytes = await readFile(new URL(import.meta.resolve(
  "@reallyme/cose/wasm/reallyme_cose_wasm_bg.wasm",
)));
const cose = await createCose(bytes);
const response = cose.executeOperation(create(CoseOperationRequestSchema, {
  operation: { case: "contractInfo", value: {} },
}));
```

In a browser, serve the loader and its adjacent WASM asset and call
`await createCose()`, or supply the asset URL explicitly.

The generated request and response schemas are exported from
`@reallyme/cose/proto`. Use the response's `outcome` and operation-specific
result tags to handle success or a structured COSE error. Transport failures
throw `CoseBoundaryError` with a stable reason code. The byte entry points take
`Uint8Array` values and return binary `CoseOperationResponseV2`. Pass private,
fixed-length buffers and wipe sensitive request and result bytes after use.
The ProtoJSON byte entry point applies the Rust contract's strict JSON rules.

For COSE_Sign1 with external keys, `sign1PrepareExternal` returns the complete
signing structure, `sign1FinishExternal` verifies the signature before emitting
an envelope, and `sign1VerifyExternal` verifies against a caller-trusted key.
These operations support ES256 and ML-DSA-44, ML-DSA-65, and ML-DSA-87. External
ML-DSA signers use pure ML-DSA with an empty context. The contract supports
detached payloads, external AAD, and authenticated `typ` and `x5chain` headers.
Key enrollment and certificate trust remain the caller's responsibility.
