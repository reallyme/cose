// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

const { createReleaseReadinessContext } = await import(process.env.RELEASE_READINESS_CORE_URL);
const context = createReleaseReadinessContext({ scriptUrl: import.meta.url, requireTrackedFiles: true });

function requireCommands(workflow, job, requirements) {
  const steps = context.extractWorkflowSteps(workflow);
  for (const [name, command] of requirements) {
    const step = steps.find((entry) => entry.job === job && entry.name === name);
    if (step?.condition !== null || (step.continueOnError !== null && step.continueOnError !== "false") ||
        !step.run?.split("\n").some((line) => line.trim() === command)) {
      context.fail(`${workflow} must run ${name} in the required ${job} job`);
    }
  }
}

switch (process.argv[2]) {
  case "typescript": {
    const workflow = ".github/workflows/npm-package-ci.yml";
    context.assertWorkflowRunStep(workflow, "Check TypeScript", "npm --prefix packages/ts run typecheck", "package");
    context.assertWorkflowRunStep(workflow, "Test the TypeScript package and WASM", "npm --prefix packages/ts test", "package");
    // A workflow command only proves that npm invoked a script. Verify that
    // the script still checks the sources and tests a fresh WASM build.
    const { scripts } = context.readJson("packages/ts/package.json");
    if (scripts?.typecheck !== "tsc --noEmit" ||
        scripts.test !== "npm run build && node --test test/*.test.mjs" ||
        scripts.build !== "node scripts/clean-dist.mjs && npm run build:wasm && tsc" ||
        scripts["build:wasm"] !== "node scripts/build-wasm.mjs" ||
        scripts["generate:check"] !== "node scripts/generate-proto.mjs --check") {
      context.fail("TypeScript CI must check generated bindings, compile sources and exercise the rebuilt WASM package");
    }
    break;
  }
  case "swift":
    requireCommands(".github/workflows/swift-package-ci.yml", "link", [
      ["Check generated Swift and Java lite bindings", "node packages/ts/scripts/generate-mobile-proto.mjs --check"],
      ["Check Swift formatting and lint rules", "swift format lint --strict --recursive Package.swift packages/swift"],
      ["Test Swift package", "swift test -Xswiftc -warnings-as-errors -Xswiftc -strict-concurrency=complete"],
    ]);
    requireCommands(".github/workflows/swift-package-preflight.yml", "swift-package", [
      ["Build SwiftPM binary artifact", "bash scripts/build_swift_xcframework.sh"],
      ["Verify and exercise the exact SwiftPM archive", "bash scripts/test_swift_release_artifact.sh"],
    ]);
    break;
  case "android":
    requireCommands(".github/workflows/android-runtime-gate.yml", "runtime", [
      ["Verify the desktop JVM JAR from an Android host-test classpath", 'bash scripts/build_jvm_native.sh "$PWD/build/jvm/native-resources"'],
      ["Verify the desktop JVM JAR from an Android host-test classpath", 'packages/kotlin/gradlew --no-daemon -p packages/kotlin check -PcoseHostTestOnly=true "-PcoseAndroidAar=$aar"'],
      ["Check Kotlin formatting and lint rules", "packages/kotlin-android/gradlew --no-daemon -p packages/kotlin-android ktlintCheck"],
      ["Build Android native libraries", "bash scripts/build_android_native.sh"],
      ["Build and seal the exact Android publication", 'packages/kotlin-android/gradlew --no-daemon -p packages/kotlin-android publishReleasePublicationToCandidateRepository "-PcoseMavenRepository=$repository"'],
      ["Build and seal the exact Android publication", 'node .release-readiness/scripts/run-consumer-check.mjs --check-package-dependencies maven "$repository"'],
      ["Verify the minified Android consumer", 'timeout --kill-after=10s 12m bash scripts/test_android_consumer.sh "$version" "$repository"'],
    ]);
    requireCommands(".github/workflows/kotlin-android-package-preflight.yml", "jvm-native", [
      ["Exercise the host JAR", "packages/kotlin/gradlew --no-daemon -p packages/kotlin check -PcoseHostTestOnly=true"],
    ]);
    requireCommands(".github/workflows/kotlin-android-package-preflight.yml", "jvm-package", [
      ["Stage and test the complete desktop JAR", 'packages/kotlin/gradlew --no-daemon -p packages/kotlin check publishReleasePublicationToCandidateRepository "-PcoseMavenRepository=$RUNNER_TEMP/jvm-publication"'],
    ]);
    break;
  default:
    context.fail("Choose the Swift, Android or TypeScript CI source policy");
}
