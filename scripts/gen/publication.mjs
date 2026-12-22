// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from publication.proto by generate_publication.mjs.
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const uint32 = value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
const safeId = value => Number.isSafeInteger(value) && value >= 0;

const isCargoDependency = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "req") && text(value.req) &&
  Object.hasOwn(value, "source") && (value.source === null || text(value.source)) &&
  (!Object.hasOwn(value, "package") || (value.package === null || text(value.package))) &&
  (!Object.hasOwn(value, "kind") || (value.kind === null || text(value.kind))) &&
  (!Object.hasOwn(value, "path") || text(value.path));

const isCargoPackage = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "version") && text(value.version) &&
  Object.hasOwn(value, "publish") && (value.publish === null || (Array.isArray(value.publish) && value.publish.every(text))) &&
  Object.hasOwn(value, "dependencies") && (Array.isArray(value.dependencies) && value.dependencies.every(isCargoDependency)) &&
  Object.hasOwn(value, "manifest_path") && text(value.manifest_path);

const isCargoMetadata = value => object(value) &&
  Object.hasOwn(value, "packages") && (Array.isArray(value.packages) && value.packages.every(isCargoPackage)) &&
  Object.hasOwn(value, "target_directory") && text(value.target_directory);

const isWorkflowRun = value => object(value) &&
  Object.hasOwn(value, "id") && safeId(value.id) &&
  Object.hasOwn(value, "head_sha") && text(value.head_sha) &&
  Object.hasOwn(value, "head_branch") && text(value.head_branch);

const isArtifact = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "id") && safeId(value.id) &&
  Object.hasOwn(value, "size_in_bytes") && safeId(value.size_in_bytes) &&
  Object.hasOwn(value, "expired") && boolean(value.expired) &&
  Object.hasOwn(value, "digest") && text(value.digest) &&
  Object.hasOwn(value, "workflow_run") && isWorkflowRun(value.workflow_run);

const isSwiftDependency = value => object(value) &&
  (!Object.hasOwn(value, "byName") || Array.isArray(value.byName)) &&
  (!Object.hasOwn(value, "target") || Array.isArray(value.target));

const isSwiftTarget = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "type") && text(value.type) &&
  (!Object.hasOwn(value, "url") || (value.url === null || text(value.url))) &&
  (!Object.hasOwn(value, "path") || (value.path === null || text(value.path))) &&
  (!Object.hasOwn(value, "checksum") || (value.checksum === null || text(value.checksum))) &&
  (!Object.hasOwn(value, "dependencies") || (Array.isArray(value.dependencies) && value.dependencies.every(isSwiftDependency)));

const isSwiftProductType = value => object(value) &&
  (!Object.hasOwn(value, "library") || Array.isArray(value.library));

const isSwiftProduct = value => object(value) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "type") && isSwiftProductType(value.type) &&
  Object.hasOwn(value, "targets") && (Array.isArray(value.targets) && value.targets.every(text));

const isSwiftPackage = value => object(value) &&
  Object.hasOwn(value, "targets") && (Array.isArray(value.targets) && value.targets.every(isSwiftTarget)) &&
  Object.hasOwn(value, "products") && (Array.isArray(value.products) && value.products.every(isSwiftProduct));

const isRustAccessor = value => object(value) &&
  Object.keys(value).every(key => ["name", "doc"].includes(key)) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "doc") && text(value.doc);

const isRustField = value => object(value) &&
  Object.keys(value).every(key => ["name", "visibility", "port", "source", "view", "representation", "width", "sources", "accessor"].includes(key)) &&
  Object.hasOwn(value, "name") && text(value.name) &&
  Object.hasOwn(value, "visibility") && text(value.visibility) &&
  (!Object.hasOwn(value, "port") || text(value.port)) &&
  (!Object.hasOwn(value, "source") || text(value.source)) &&
  (!Object.hasOwn(value, "view") || text(value.view)) &&
  (!Object.hasOwn(value, "representation") || text(value.representation)) &&
  (!Object.hasOwn(value, "width") || uint32(value.width)) &&
  (!Object.hasOwn(value, "sources") || (Array.isArray(value.sources) && value.sources.every(text))) &&
  (!Object.hasOwn(value, "accessor") || isRustAccessor(value.accessor));

const isRustOmission = value => object(value) &&
  Object.keys(value).every(key => ["fields", "reason"].includes(key)) &&
  Object.hasOwn(value, "fields") && (Array.isArray(value.fields) && value.fields.every(text)) &&
  Object.hasOwn(value, "reason") && text(value.reason);

const isRustProjection = value => object(value) &&
  Object.keys(value).every(key => ["binding", "message", "fields", "borrowed", "non_exhaustive", "copy", "accessors", "omit"].includes(key)) &&
  Object.hasOwn(value, "binding") && text(value.binding) &&
  Object.hasOwn(value, "message") && text(value.message) &&
  Object.hasOwn(value, "fields") && (Array.isArray(value.fields) && value.fields.every(isRustField)) &&
  (!Object.hasOwn(value, "borrowed") || boolean(value.borrowed)) &&
  (!Object.hasOwn(value, "non_exhaustive") || boolean(value.non_exhaustive)) &&
  (!Object.hasOwn(value, "copy") || boolean(value.copy)) &&
  (!Object.hasOwn(value, "accessors") || boolean(value.accessors)) &&
  (!Object.hasOwn(value, "omit") || (Array.isArray(value.omit) && value.omit.every(isRustOmission)));

const isProjectionDigest = value => object(value) &&
  Object.keys(value).every(key => ["path", "sha256"].includes(key)) &&
  Object.hasOwn(value, "path") && text(value.path) &&
  Object.hasOwn(value, "sha256") && text(value.sha256);

const isProjectionInventory = value => object(value) &&
  Object.keys(value).every(key => ["version", "inputs", "outputs"].includes(key)) &&
  Object.hasOwn(value, "version") && uint32(value.version) &&
  Object.hasOwn(value, "inputs") && (Array.isArray(value.inputs) && value.inputs.every(isProjectionDigest)) &&
  Object.hasOwn(value, "outputs") && (Array.isArray(value.outputs) && value.outputs.every(isProjectionDigest));

function digestPairs(entries) {
  if (entries.length === 0) throw new TypeError("empty projection inventory");
  return Array.from(entries, ({ path, sha256 }, i) => {
    if (!/^[a-zA-Z0-9_.+@/-]+$/u.test(path) || path.split("/").some(part => !part || part === "." || part === "..") ||
        (i > 0 && path <= entries[i - 1].path) || !/^[a-f0-9]{64}$/u.test(sha256)) {
      throw new TypeError("invalid projection digest");
    }
    return [path, sha256];
  });
}

export function encodeProjectionInventory(value) {
  if (!isProjectionInventory(value) || value.version !== 1) throw new TypeError("invalid projection inventory");
  const { version, inputs, outputs } = value;
  return JSON.stringify({ version, inputs: digestPairs(inputs), outputs: digestPairs(outputs) }, null, 2) + "\n";
}

export function decodeCargoMetadata(source) {
  const value = JSON.parse(source);
  if (!isCargoMetadata(value)) throw new TypeError("invalid CargoMetadata record");
  return value;
}

export function decodeArtifact(source) {
  const value = JSON.parse(source);
  if (!isArtifact(value)) throw new TypeError("invalid Artifact record");
  return value;
}

export function decodeSwiftPackage(source) {
  const value = JSON.parse(source);
  if (!isSwiftPackage(value)) throw new TypeError("invalid SwiftPackage record");
  return value;
}

export function decodeRustProjection(source) {
  const value = JSON.parse(source);
  if (!isRustProjection(value)) throw new TypeError("invalid RustProjection record");
  return value;
}
