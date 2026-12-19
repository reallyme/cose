// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const args = process.argv.slice(2);
const check = args.length === 1 && args[0] === "--check";
requireCondition(check || args.length === 0, "Expected only --check or no arguments");
const schema = "reallyme/cose/v1/cose.proto";
const operations = new Set(["sign1_prepare_external", "sign1_finish_external", "sign1_verify_external"]);
const stage = mkdtempSync(join(tmpdir(), "cose-mobile-"));
function requireCondition(condition, message) {
  if (!condition) throw new TypeError(message);
}

// The generated directories are compiled as source roots. An extra file
// there would escape a freshness check limited to the expected filename.
function checkBindingTree(directory, expected) {
  const files = readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter(entry => !entry.isDirectory());
  requireCondition(
    files.length === 1 && files[0].isFile() &&
      relative(directory, join(files[0].parentPath, files[0].name)) === expected,
    "Unexpected mobile protobuf output",
  );
}

try {
  for (const [tool, version] of [["buf", "1.76.0"], ["protoc", "libprotoc 37.0"], ["protoc-gen-swift", "protoc-gen-swift 1.44.0"]]) {
    requireCondition(execFileSync(tool, ["--version"], { encoding: "utf8" }).trim() === version, version + " required");
  }
  const descriptors = fromBinary(FileDescriptorSetSchema, execFileSync("buf", [
    "build", "--as-file-descriptor-set", "--exclude-source-info", "-o", "-",
  ], { cwd: root }), { readUnknownFields: false });
  const file = descriptors.file.find((entry) => entry.name === schema);
  requireCondition(file?.options?.javaPackage && file.options.swiftPrefix, "Missing COSE descriptor");

  // Limit the private SDK bindings to reachable types. Never copy field
  // numbers, oneof discriminants, or enum values into a second schema.
  const names = new Set(["CoseOperationRequest", "CoseOperationResult"]);
  for (const name of names) {
    const message = file.messageType.find((value) => value.name === name);
    if (!message) {
      requireCondition(file.enumType.some((value) => value.name === name), "Unknown COSE type");
      continue;
    }
    if (name === "CoseOperationRequest" || name === "CoseOperationResult") {
      message.field = message.field.filter((field) => operations.has(field.name));
      requireCondition(message.field.length === operations.size, "Missing Sign1 operation");
    }
    for (const field of message.field) {
      if (field.typeName) names.add(field.typeName.slice(file.package.length + 2));
    }
  }
  file.messageType = file.messageType.filter((value) => names.has(value.name));
  file.enumType = file.enumType.filter((value) => names.has(value.name));
  // Buffa extensions configure Rust generation only. A private namespace
  // prevents collisions with clients compiling the full public descriptor.
  file.dependency = [];
  file.options.javaPackage = "me.really.cose.internal.wire";
  file.options.javaMultipleFiles = false;
  file.options.javaOuterClassname = "Sign1Proto";
  file.options.swiftPrefix = "Mobile";
  descriptors.file = [file];
  const input = join(stage, "descriptor.bin");
  writeFileSync(input, toBinary(FileDescriptorSetSchema, descriptors));
  // Both SDKs consume the same restricted descriptor. Buf stages each
  // package's declared output tree before we compare or install bindings.
  for (const [sdk, directory, binding] of [
    ["kotlin", "src/main/generated/java", "me/really/cose/internal/wire/Sign1Proto.java"],
    ["swift", "Sources/Generated", "cose.pb.swift"],
  ]) {
    const packageRoot = join(root, "packages", sdk);
    execFileSync("buf", ["generate", input + "#format=binpb", "--output", stage], {
      cwd: packageRoot, stdio: "inherit",
    });
    const output = join(packageRoot, directory);
    const target = join(output, binding);
    checkBindingTree(join(stage, directory), binding);
    const bytes = readFileSync(join(stage, directory, binding));
    if (check) {
      checkBindingTree(output, binding);
      requireCondition(bytes.equals(readFileSync(target)), "Stale generated mobile protobuf bindings");
    } else {
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, bytes);
    }
  }
} finally {
  rmSync(stage, { recursive: true, force: true });
}
