// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from publication.proto by generate_publication.mjs.
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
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
