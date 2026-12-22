// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from google.protobuf.FileDescriptorSet by generate_descriptor_reader.mjs.
// Buf resolves extensions. The consuming generators check each custom option.
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const int32 = value => Number.isInteger(value) && value >= -2147483648 && value <= 2147483647;
const decimal = value => Number.isFinite(value) || ["NaN", "Infinity", "-Infinity"].includes(value);
const unsigned = value => text(value) && /^[0-9]{1,20}$/u.test(value) && BigInt(value) <= 18446744073709551615n;
const signed = value => text(value) && /^-?[0-9]{1,19}$/u.test(value) &&
  BigInt(value) >= -9223372036854775808n && BigInt(value) <= 9223372036854775807n;
const list = check => (items, depth) => Array.isArray(items) && items.every(item => check(item, depth));
const nested = id => (item, depth) => records[id](item, depth + 1);

function record(extensions, fields) {
  return (value, depth) => {
    if (depth > 128 || value === null || typeof value !== "object" || Array.isArray(value)) return false;
    for (const [key, item] of Object.entries(value)) {
      if (extensions && /^\[(?:[A-Za-z_][A-Za-z_0-9]*\.)*[A-Za-z_][A-Za-z_0-9]*\]$/u.test(key)) continue;
      if (!Object.hasOwn(fields, key) || !fields[key](item, depth)) return false;
    }
    return true;
  };
}

const records = [
  // 0 google.protobuf.FileDescriptorSet
  record(true, {
    file: list(nested(1)),
  }),
  // 1 google.protobuf.FileDescriptorProto
  record(false, {
    name: text,
    package: text,
    dependency: list(text),
    publicDependency: list(int32),
    weakDependency: list(int32),
    optionDependency: list(text),
    messageType: list(nested(2)),
    enumType: list(nested(10)),
    service: list(nested(22)),
    extension: list(nested(3)),
    options: nested(26),
    sourceCodeInfo: nested(27),
    syntax: text,
    edition: text,
  }),
  // 2 google.protobuf.DescriptorProto
  record(false, {
    name: text,
    field: list(nested(3)),
    extension: list(nested(3)),
    nestedType: list(nested(2)),
    enumType: list(nested(10)),
    extensionRange: list(nested(15)),
    oneofDecl: list(nested(18)),
    options: nested(20),
    reservedRange: list(nested(21)),
    reservedName: list(text),
    visibility: text,
  }),
  // 3 google.protobuf.FieldDescriptorProto
  record(false, {
    name: text,
    number: int32,
    label: text,
    type: text,
    typeName: text,
    extendee: text,
    defaultValue: text,
    oneofIndex: int32,
    jsonName: text,
    options: nested(4),
    proto3Optional: boolean,
  }),
  // 4 google.protobuf.FieldOptions
  record(true, {
    ctype: text,
    packed: boolean,
    jstype: text,
    lazy: boolean,
    unverifiedLazy: boolean,
    deprecated: boolean,
    weak: boolean,
    debugRedact: boolean,
    retention: text,
    targets: list(text),
    editionDefaults: list(nested(5)),
    features: nested(6),
    featureSupport: nested(7),
    uninterpretedOption: list(nested(8)),
  }),
  // 5 google.protobuf.FieldOptions.EditionDefault
  record(false, {
    edition: text,
    value: text,
  }),
  // 6 google.protobuf.FeatureSet
  record(true, {
    fieldPresence: text,
    enumType: text,
    repeatedFieldEncoding: text,
    utf8Validation: text,
    messageEncoding: text,
    jsonFormat: text,
    enforceNamingStyle: text,
    defaultSymbolVisibility: text,
    enforceProtoLimits: text,
  }),
  // 7 google.protobuf.FieldOptions.FeatureSupport
  record(false, {
    editionIntroduced: text,
    editionDeprecated: text,
    deprecationWarning: text,
    editionRemoved: text,
    removalError: text,
  }),
  // 8 google.protobuf.UninterpretedOption
  record(false, {
    name: list(nested(9)),
    identifierValue: text,
    positiveIntValue: unsigned,
    negativeIntValue: signed,
    doubleValue: decimal,
    stringValue: text,
    aggregateValue: text,
  }),
  // 9 google.protobuf.UninterpretedOption.NamePart
  record(false, {
    namePart: text,
    isExtension: boolean,
  }),
  // 10 google.protobuf.EnumDescriptorProto
  record(false, {
    name: text,
    value: list(nested(11)),
    options: nested(13),
    reservedRange: list(nested(14)),
    reservedName: list(text),
    visibility: text,
  }),
  // 11 google.protobuf.EnumValueDescriptorProto
  record(false, {
    name: text,
    number: int32,
    options: nested(12),
  }),
  // 12 google.protobuf.EnumValueOptions
  record(true, {
    deprecated: boolean,
    features: nested(6),
    debugRedact: boolean,
    featureSupport: nested(7),
    uninterpretedOption: list(nested(8)),
  }),
  // 13 google.protobuf.EnumOptions
  record(true, {
    allowAlias: boolean,
    deprecated: boolean,
    deprecatedLegacyJsonFieldConflicts: boolean,
    features: nested(6),
    uninterpretedOption: list(nested(8)),
  }),
  // 14 google.protobuf.EnumDescriptorProto.EnumReservedRange
  record(false, {
    start: int32,
    end: int32,
  }),
  // 15 google.protobuf.DescriptorProto.ExtensionRange
  record(false, {
    start: int32,
    end: int32,
    options: nested(16),
  }),
  // 16 google.protobuf.ExtensionRangeOptions
  record(true, {
    uninterpretedOption: list(nested(8)),
    declaration: list(nested(17)),
    features: nested(6),
    verification: text,
  }),
  // 17 google.protobuf.ExtensionRangeOptions.Declaration
  record(false, {
    number: int32,
    fullName: text,
    type: text,
    reserved: boolean,
    repeated: boolean,
  }),
  // 18 google.protobuf.OneofDescriptorProto
  record(false, {
    name: text,
    options: nested(19),
  }),
  // 19 google.protobuf.OneofOptions
  record(true, {
    features: nested(6),
    uninterpretedOption: list(nested(8)),
  }),
  // 20 google.protobuf.MessageOptions
  record(true, {
    messageSetWireFormat: boolean,
    noStandardDescriptorAccessor: boolean,
    deprecated: boolean,
    mapEntry: boolean,
    deprecatedLegacyJsonFieldConflicts: boolean,
    features: nested(6),
    uninterpretedOption: list(nested(8)),
  }),
  // 21 google.protobuf.DescriptorProto.ReservedRange
  record(false, {
    start: int32,
    end: int32,
  }),
  // 22 google.protobuf.ServiceDescriptorProto
  record(false, {
    name: text,
    method: list(nested(23)),
    options: nested(25),
  }),
  // 23 google.protobuf.MethodDescriptorProto
  record(false, {
    name: text,
    inputType: text,
    outputType: text,
    options: nested(24),
    clientStreaming: boolean,
    serverStreaming: boolean,
  }),
  // 24 google.protobuf.MethodOptions
  record(true, {
    deprecated: boolean,
    idempotencyLevel: text,
    features: nested(6),
    uninterpretedOption: list(nested(8)),
  }),
  // 25 google.protobuf.ServiceOptions
  record(true, {
    features: nested(6),
    deprecated: boolean,
    uninterpretedOption: list(nested(8)),
  }),
  // 26 google.protobuf.FileOptions
  record(true, {
    javaPackage: text,
    javaOuterClassname: text,
    javaMultipleFiles: boolean,
    javaGenerateEqualsAndHash: boolean,
    javaStringCheckUtf8: boolean,
    optimizeFor: text,
    goPackage: text,
    ccGenericServices: boolean,
    javaGenericServices: boolean,
    pyGenericServices: boolean,
    deprecated: boolean,
    ccEnableArenas: boolean,
    objcClassPrefix: text,
    csharpNamespace: text,
    swiftPrefix: text,
    phpClassPrefix: text,
    phpNamespace: text,
    phpMetadataNamespace: text,
    rubyPackage: text,
    features: nested(6),
    uninterpretedOption: list(nested(8)),
  }),
  // 27 google.protobuf.SourceCodeInfo
  record(true, {
    location: list(nested(28)),
  }),
  // 28 google.protobuf.SourceCodeInfo.Location
  record(false, {
    path: list(int32),
    span: list(int32),
    leadingComments: text,
    trailingComments: text,
    leadingDetachedComments: list(text),
  }),
];

export function decodeDescriptor(source) {
  const input = typeof source === "string" ? source : new TextDecoder("utf-8", { fatal: true }).decode(source);
  const value = JSON.parse(input);
  if (!records[0](value, 0) || !value.file?.length) throw new TypeError("invalid Buf descriptor set");
  return value;
}
