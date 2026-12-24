#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash, timingSafeEqual } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync, realpathSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve, sep } from "node:path";

// Verify the immutable official package before executing its runner. Local
// checker/module digests remain review tripwires; the package runner supplies
// the core and enforces proof that every applicable source policy was invoked.
const RELEASE_READINESS_COMMIT = "b7bc41f74617317ea398a028d59b75fcbf16932d";
const RELEASE_READINESS_CORE_SHA256 =
  "74223345c31a1bb8018139b0e2626d2127900ec7fac20315142e551d86c08e6d";
const LOCAL_CHECKER_SHA256 =
  "bd74515b045d2b82989ba1826047fc61e808e9e7a52fd1f905f2836bc5206d64";
const RELEASE_READINESS_CORE_URL =
  `https://raw.githubusercontent.com/reallyme/release-readiness/${RELEASE_READINESS_COMMIT}/core.mjs`;
const RELEASE_READINESS_RUNNER_SHA256 =
  "3b2bbaa0220553f67e5035988e38e01d10cf66ff97bacbbf49b95f43f015a53f";
const RELEASE_READINESS_PACKAGE_SHA256 =
  "71a5f3bafeb57230b7e8ce1f351f00bf229b3e97553e481a5de4c6bfa74beb98";
const RELEASE_READINESS_SUPPORT_FILES = [
  ["scripts/android-publication.mjs", "539660a91b7b9150a9d85cafff35c5bbefd97a57541d2343f55f1d1243e3be7b"],
  ["scripts/android-runtime.mjs", "5e80d5dee4a1ac225dfe155dd6d5477e1c52bc18be103f7b6fef181a0d4cb3c9"],
  ["scripts/architecture-capabilities.mjs", "2026cd907700a1e6fd4d190f02fb6bf75c4f825a845d6dd343e928fafe293930"],
  ["scripts/architecture-graph.mjs", "7b8da364c0538a66bcead657ccf7aef06f5da58f2e30a34e0e8b69fb17a257c7"],
  ["scripts/capability-ownership.mjs", "5b87f2827d25d0e7f2d49c60f26dedc7d7128f4edb713009c2295c87200118c1"],
  ["scripts/cargo-dependencies.mjs", "dac49f5c1840fd6bcb7f41cd3a8351979c1a2d85ee49b3dd18f37bf361305c5a"],
  ["scripts/cargo-manifests.mjs", "ed761e98adfd722be9f301ac52c86a57f7810092ea146c82ba77de299b77013e"],
  ["scripts/cargo-resolution.mjs", "3ee6b91318f4d0e35d8b6cb895e57267ac74e7109120daca0924236be6e1b9d6"],
  ["scripts/check-before-push.mjs", "17de38284d5a654e296898ee0e25b73a98846ad2b7368e805fc0a5c221ed534e"],
  ["scripts/codec-framing.mjs", "6d0196c6e143b8252596027f45be23bf7c76c324bd5cb3ed7e53d70356c45e22"],
  ["scripts/consumer-reports.mjs", "901b4de8acea3dbf1d05259442f6881b2f7037d2fcdb69da4b104e64b62c9b7d"],
  ["scripts/contract-primitives.mjs", "168e068b44e95a3ad80da1016401dfade3b0888ad4bc0fcc16abeb687c3d55f8"],
  ["scripts/core-archetypes.mjs", "3ef69b2ce5d20517464d23e528c64a979b82aab9a35a34bf76d9ec723358eefa"],
  ["scripts/core-assertions.mjs", "d06e124444126932455fcdd1440dc625a484f0674651c45f74efb1c2861fe647"],
  ["scripts/core-buffa.mjs", "d59ae07eeaec9176c3f60814f6236549a1c602a8e77b78154f089d9e20348872"],
  ["scripts/core-cargo.mjs", "71491cb21b7965703d93f17fc47490d39b08a026109e55cf28b342aa6b8a9a19"],
  ["scripts/core-consumer.mjs", "af1485b7abcdc92a016e08b3c02d9813fbc2288ceb75fbace0a7c581b2ba6500"],
  ["scripts/core-freshness.mjs", "5b6b6cd795926bf9934f875780a1a7be573b76ddeb5db2b14cb668f7bd417aec"],
  ["scripts/core-hardening.mjs", "356392c8cfa3495d05a0e91805e3ca8afdd575c78d74f64771c6e524482565dc"],
  ["scripts/core-inventory.mjs", "53235815495238eeca7fc4d3b5ebfd2a6b8ca4920d0dfc0bd9134d7f9555cae4"],
  ["scripts/core-kotlin-source.mjs", "92ea520389c44862e2c51c592dafd683d3a8b76002f1ad19c8ed78ea78558623"],
  ["scripts/core-protobuf-release.mjs", "3119030bf9bd927465d98fa2a888868ed8e5fe04c38b16bfe87a5309fc97860b"],
  ["scripts/core-protobuf.mjs", "5860b3142586888498aa1abc2e1c6d6f3d1074a5884662c22cb373ad67e1154c"],
  ["scripts/core-provider.mjs", "29e5a2b52e0062af6721b2c6dd1f04b956154a489dcb64e9882f74ad50779e95"],
  ["scripts/core-repository-io.mjs", "e2644d5ebdaf1f335328ee3a75647eaab4ede579711d315cfb68d839263a85a2"],
  ["scripts/core-repository-shape.mjs", "4e2068ac9f7941f77e38895cd7e53c5651b54f262bd456ce7a8f908806720dbb"],
  ["scripts/core-rust-release.mjs", "0f50fa663edbd6b76ab3d6dee0b5ac84f4322b25de273a2a9d4eb78f8aafa064"],
  ["scripts/core-rust-source.mjs", "85c56a03b87033d7163b5afed5effea6f51743906a281dfbba5fe04ae44c4245"],
  ["scripts/core-schema.mjs", "e34318cc67b2dc35c1705532479ef17eee51edcf3798728f775000f2b255a176"],
  ["scripts/core-scrub.mjs", "126e7acfc5940fa53b86d432cfb1e62e2e5f90188eec4dea559890530cf8d9ce"],
  ["scripts/core-sdk-source.mjs", "b564361865f9c3eb3051ce890ed2fe18266cad32156eccb6d01d31f8eedaa135"],
  ["scripts/core-source-limits.mjs", "ffd35807aea8f0d3d491660f77f277457ddbd7c810ff225a7c078d834f928343"],
  ["scripts/core-source-policies.mjs", "2f5d3ec5047429bb0bfde2945d3481be47dc111c10c20c2de140e538bd84cb15"],
  ["scripts/core-source-state.mjs", "3118e1ad2089aecd7373111f1db8e3b672d984f43d0565d71e7a03e1f4478de4"],
  ["scripts/core-v10-policies.mjs", "9f1338745820f780ac9888256bb0a8f4cb7cc26b2bf18221ecaf02a878501c65"],
  ["scripts/core-versions.mjs", "5278ed02553f0f571e4ed51e9cd96e7f28af45d2e696f595c6c47ec75958754b"],
  ["scripts/core-workflow-evidence.mjs", "e37f15f2aa915b9bac1e6dad5fccabb87e5e37b010f4c53feb62895c2f3472ee"],
  ["scripts/core-workflow-jobs.mjs", "edae5e107c44362af4a96ede575d790bc43ae66f00f035795593cad396f2dd7b"],
  ["scripts/core-workflow-paths.mjs", "397190f87ab0b2fedd6c31cc7986b9a097534a1897750eecce4677c15529962a"],
  ["scripts/core-workflow-scalars.mjs", "10f04817096a9f9fd9abcb632cfd212527985f7ecb12363bcf3911a484f5062a"],
  ["scripts/core-workflow-steps.mjs", "0cb0efacfb2654f9833a450ed7832a35308a3cc006afb3a50956c2df768c1c27"],
  ["scripts/core-workflow-tools.mjs", "e113c82aa83e3595a7a89aab09a4215ad8615ef334536ec0db406e6bf5c828ba"],
  ["scripts/core-workflows.mjs", "7055c5733cfff7f284f74bce5fe3f0be12aa67853bf0864b305fdb86d2cffa5e"],
  ["scripts/cose-callbacks.mjs", "e480a2c282a90dca5f569248c72545da8432e35e543f0806fd9100d98511c7d7"],
  ["scripts/cose-native.mjs", "3ccbb097d37e6cc8be13a251765c646ecc1bdec5811fef85cb276823e80a7b29"],
  ["scripts/cose-projections.mjs", "72f0338b5f7a0435ef66392eba27eb8d40f29ba46fce3539ec5c4d6fd979eb80"],
  ["scripts/dependency-compatibility.mjs", "d825c1023983ca13121508c73c3da94fe2ca4791d58e0e31269c963fcbd378dd"],
  ["scripts/dependency-holds.mjs", "05f6256a0a4478e107b93d3906a794bb8ddb27a37a18c52b1c817ae5ad8d8962"],
  ["scripts/dependency-maintenance.mjs", "e7e8ca267a2f8bfcef936f3f390707deb4c453fa714f626718702447b9107015"],
  ["scripts/dependency-metadata.py", "4c01a8ce235f0475f931924117424abf52effaaa8acbd66784ae19c2efa87fb0"],
  ["scripts/dependency-ranges.mjs", "ff1836ba1b55c88a91469bc74854d23308ba441df50989b9b05cad12c84ec07f"],
  ["scripts/dependency-selection.mjs", "ea8825b40de67ede629c81de85932919b6d39bf5a7a1f81caec8051f71a8478f"],
  ["scripts/dependency-stages.mjs", "c0830640ba174e2724bdf6a75ee8faed81c963df5bea7c95bf5e3e28e5fc18c7"],
  ["scripts/dependency-updates.mjs", "eb5f4dc38aef38112f7b17a2996df1eb2b489916e4f1f03b452bd1f50fa57203"],
  ["scripts/dependency-versions.mjs", "e9e152632ac631cf944943ee343a4b201653ca319e95a2714d9a0673905c9c44"],
  ["scripts/descriptor-set.mjs", "4e99ba282a4ce64c058bed7cd2907fddb9f4acabef2d2fbcb87d11178be74a53"],
  ["scripts/diagnostics.mjs", "07ee81514a3a4e1a9d23eaffcdba29d1e48b89069e410486d8c1809cf7ff7d29"],
  ["scripts/documentation-policy.mjs", "4fa4bd08e01bca59e9ef3c80e331c371b56ab769195be84366f5a71a6c548859"],
  ["scripts/ecosystem-regression.mjs", "fdff16cd917f9cf5585ef70db556191ba2acc04e44d46dcf7665866cbf8e615f"],
  ["scripts/gradle-inventory.mjs", "b4b85e273791e9a6298b9d66ffd3016b4e74356e5308e47fc3d172ef66d7bfdc"],
  ["scripts/guarded-json.mjs", "54c06e4c8ddc5eec1c6362dbe4800d29be6cfb5903b302bd22242b31d5cb79b6"],
  ["scripts/isolated-regeneration.mjs", "ee9783917e862b565db8313a343d013129b85bb07eaf2c5f49ba5e53b6ebfea5"],
  ["scripts/javascript-evidence.mjs", "ba4bd2442404e39ba068a66d5d09e33682410ac1afa7a599dd70ad60c27f36f3"],
  ["scripts/javascript-module-scope.mjs", "5435615126b4dc235184a62b4aa773c6d4f35786021b5dbb1fa499cb7af153db"],
  ["scripts/javascript-output-probe.mjs", "27b75f56aabcbbd225fef141153519c16de27abb6d917bd3462415d9a3195126"],
  ["scripts/javascript-projections.mjs", "9ff3a973592dd82cc8467448be4e581f7310b8996e5a6abe04c203abb5ffa61f"],
  ["scripts/javascript-roles.mjs", "374bd71e0af3b28e76c2341600f54b17d8193858ea550f2e444585afc4ea43d8"],
  ["scripts/javascript-rust-literals.mjs", "c5ff5520983908a54f0d4432ff2c64c598f430119c1e112765a5af9c6efd8efe"],
  ["scripts/javascript-rust-output.mjs", "51aa23d6c990bae17a101c060cd94b069230ed3b103e49e6e0a5356a8df75605"],
  ["scripts/javascript-source-output.mjs", "5ce78572fbfb3cf8d595ed26d39af6bfbf778dca0f1a9b426428fb216894a6ea"],
  ["scripts/javascript-source-slots.mjs", "0a5867b0bed9016d42ba1fd93f98309a80af6abdeb421d8dfecc43d336ba5e6d"],
  ["scripts/jose-json.mjs", "f160e3977d89c3072fc18b07f369c9f93b25cc553101b49071b6cf1828e59b2e"],
  ["scripts/jose-views.mjs", "59fcf7fd801129fd9faf03402e66ddb4d8322602b55fad58a362444721129797"],
  ["scripts/npm-declarations.mjs", "a3c49d541ba1666682fa7ccbe81dcbff3ff2a360d148f083b2dbaf2f44111a66"],
  ["scripts/package-verification.mjs", "4a1aa8b9ca5b0e0e641cc37f4cb4daa69b87c8c2e92683589bd845f135043dc5"],
  ["scripts/panic-safety.mjs", "e4a1c8956deaad27b58fc2ac2bcb37d6e0642e2ed528c601fcfc411a1c5512b4"],
  ["scripts/protobuf-bindings.mjs", "ffc133c9db444786cfc43ca7875e9c7161de2694046d932f1e5cd9fb56e6ad2c"],
  ["scripts/protobuf-buffa.mjs", "e5a143cf5f95a2accbdc9a7761b062398f4a2a05475041b1c81b4cc67f007f4e"],
  ["scripts/protobuf-cose-sdk.mjs", "7ee955d83d34d1c676d2b5d39a91fe04feef51ba01b2f9e9ba87fbb589168355"],
  ["scripts/protobuf-cose.mjs", "bd62808089cdc7afb420f2bd14d2fde06fe26712ef7b1f5b9e7d8d9857a4f73c"],
  ["scripts/protobuf-declarations.mjs", "a6211c008b135aa25eaacebda9a1f72ef9f7400fc1f475c9d17357ee8006f122"],
  ["scripts/protobuf-framework.mjs", "6569c221c21a80ca3dbf80dd3d9511b0a0692eafb6954b3f9e01d016301ccef6"],
  ["scripts/protobuf-jose-rust.mjs", "9ca828b2bb1ad676dd4b6d16a269fdccec20e0df275f062f2a40e2e8b83f0198"],
  ["scripts/protobuf-jose-sdk.mjs", "b8e7d950e93b28a445a4c83fff28a3e5690438f2808e8bf3baf419f7742b07c5"],
  ["scripts/protobuf-json.mjs", "ca4d306d1bfa22b0d7a5b0c2e3681efef315fbbef0fdeaa0ff64ee853f1ce98d"],
  ["scripts/protobuf-kotlin-tests.mjs", "2f665a1a37e19e79a81d99cd330949b7796ee4c97afdbe9e815c5b5912961ed4"],
  ["scripts/protobuf-lex.mjs", "c135f29e4ce303afed80ffc6169eb847bdd18a9ecda87b39a4912c72f2c63267"],
  ["scripts/protobuf-ownership.mjs", "9a472e5eb9461da627d641e9eb605aebdfc85303556678c860f63ee656fa9bd8"],
  ["scripts/protobuf-package-surface.mjs", "e058446077ebec9b25677ca334211af01e1dff6ed50e7e5c0da5355ec296dfb3"],
  ["scripts/protobuf-projections.mjs", "4fc75148215648bd0186949e28718663950a2e11df4af1df9900f9890599a937"],
  ["scripts/protobuf-python.py", "7a3e659a5e4f4a5e0f4ae2aafb184caa7d20c5694d563de99f36d95167eadb7d"],
  ["scripts/protobuf-runtime.mjs", "3ac7f93f949fbee03661f020f741430e6fa807f6a3827ff73ff36a307796d649"],
  ["scripts/protobuf-rust.mjs", "3952f78585234e86ba0f07e9825959d349456390f87780ae7c1d13955330a78c"],
  ["scripts/protobuf-source.mjs", "1c58fbecf8e25c95e8791e1949705090ed62511aaab1da70a11b4a026c623831"],
  ["scripts/protobuf-typescript.mjs", "04a2e27ab45cb2f52a816b0c71500af2b75b1c6a04527503dcf5b0e668679042"],
  ["scripts/protobuf_python_calls.py", "6700a40a19d56717967bef38a8769954788aae7be09178c28f273bc5ea204ac6"],
  ["scripts/protobuf_python_commands.py", "f56e282a38f0fdaf289481fdbb84fb3db843a205e290c56f3442351956c23df9"],
  ["scripts/protobuf_python_errors.py", "de992f2ed1b144407bcf796b5d06cf6e07a0ff04ec6e87a85503a9a1e7b3717c"],
  ["scripts/protobuf_python_probes.py", "c8f0d190c0b21f409a1be420f03aac5fb2ddad82a7be5369afb673ab945d91ab"],
  ["scripts/protobuf_python_roles.py", "8283ad219f924e3d4f5861c1eece9968c11d110c288482839b3749b5c8288f6b"],
  ["scripts/provenance-inventory.mjs", "e41b5ebace9f5c237df53b89baadf418be74395a92861714834a56942d54a06d"],
  ["scripts/provenance.mjs", "47c8647a23c0437ee8bcab27d2fbfd4cf4e63516334bac6e3378daa82902d144"],
  ["scripts/public-ci.mjs", "1d22c142b996f83b5d711504ccc368be1bdfb5f2e10aaefca98005d1f0f6286c"],
  ["scripts/public-release.mjs", "edc9f78ae8dde5bcc0d1e556b47b8ab15809346e2177467a5752d8583c46f74a"],
  ["scripts/public-repo-policy.mjs", "6ab3e85f5bc49e4af13d14c3648ad60a8137dc76dc6095be1dd261e99c9891e5"],
  ["scripts/publication-paths.py", "34de1a347aae95feb873f978ccf1357e5c9ee0d668965c669f636163c6eabe18"],
  ["scripts/release-config.mjs", "75a75f134860ffb5fe95e83b56f50ccfe7c683cf02c02d5924c4003308ad311e"],
  ["scripts/release-evidence.mjs", "9995545258ac0af87f60674cb56c1a6756ca1de62054927fa90c47d0ea17fb17"],
  ["scripts/release-workflows.mjs", "218a0830d185b88b5f5637edc053364d6628561e53056ab0d2e15edf6146a071"],
  ["scripts/repository-privacy.mjs", "878906732964991aa2f06332446137accc6f697b5211e34abbc60fe8e3b8d843"],
  ["scripts/resource-guarantees.mjs", "29096b63abf2435557db37de05255fe63c705137cd70a1c7a0679fc31e427367"],
  ["scripts/rust-build-evidence.mjs", "7890eee93d5ca57d12b08c9598b87ca87b414a0adb67e429625ac0e9fde86f1a"],
  ["scripts/rust-cargo-visibility.mjs", "1968c59b7f67783894d268c4affe6b06cde2fbb24e84eb557a29c1adca11320a"],
  ["scripts/rust-exports.mjs", "5ca8425bd498cd299d3807c01b19510f1e0aac4d484703ed20558dc048d45ffd"],
  ["scripts/rust-fixtures.mjs", "3a158ae6a8380bb08ab850bd3a8799337680499cd997711373c7a1d58cef221f"],
  ["scripts/rust-service-roles.mjs", "9ddd812310285d08b4ff79cb7bf0f314b9291762dfb7d73c12e7241be2596ded"],
  ["scripts/rust-signatures.mjs", "b735428d1289e6ba2074ca32d80e73c6a44d6aa1aec4652f73bf0ad583a39a95"],
  ["scripts/rust-string-data.mjs", "0cebceb7003316c5f8d22a59458ff2ff99a0efa4267fabed8b68505716b9af86"],
  ["scripts/rust-targets.mjs", "cc985b0a224b91f81f51df1e2131d1696d13fe187865b24f3ea5ee5dc1e32ac0"],
  ["scripts/rust-visibility.mjs", "e7725d6e61077dc305f9bea5dab8abd984d93f4c7cdd8f5af90c8e3e0a403d52"],
  ["scripts/rustdoc-api.mjs", "0c7221ef4186a88046277862aa4e0dbba13fdd24d1ce326e1ae947ea89a26477"],
  ["scripts/secondary-dependencies.mjs", "1fb452544cd7d38569b7c7cee65527a696a3d367e5591b9b4fba451f11943cd1"],
  ["scripts/secondary-inputs.mjs", "c42d85223ea3c56f1886d8efe5af2499b50c9789ece31acd766abef3bdd3f326"],
  ["scripts/self-compliance.mjs", "9e42ed9505711834795d730edaf781300837744905c7b6b9ce1b52ae4c1288eb"],
  ["scripts/semantic-analysis.mjs", "e4afa49c7907e464e18a55f8eeba971540b06e802c222f3f09501b8c7bb33447"],
  ["scripts/source-complexity.mjs", "cf89f0cf2258359955a863b288e252be94c47f393894703fc0c0d0ab82ecb1f9"],
  ["scripts/tooling-compatibility.mjs", "87543c947d3325bdd967406813771d2df7e4402d6cdcb1fea3d6e1c4d21a6e25"],
  ["scripts/tooling-inputs.mjs", "9cf60c8f1bedd32a4f1789ebc8980f6b07cd03d16dfee87ce09f6c943c76ef78"],
  ["scripts/typescript-api.mjs", "f5dab5ae6857dff6eb77c314e8d86f87a2f257cfa1fac8f55fe27387e7bd695d"],
  ["scripts/typescript-compiler.mjs", "5720d64a437257b7ed7dba01eccb6c97b797e1e6a0a42157da524ff33656250e"],
  ["scripts/typescript-crypto.mjs", "372aa0f4e02ef73127c7d4aae163ae6a18b616e0cdb4a7a5c1af2d66e42a0812"],
  ["scripts/typescript-entrypoints.mjs", "404565e8191c884b2681e0ec73c10f592342c978b67f474b5beefdda980638b5"],
  ["scripts/typescript-private.mjs", "359db8d5f5e2f1b624337299856644787edef5218c19e0f3d9b65eb129b8d9a7"],
  ["scripts/typescript-usage.mjs", "b89bad52d79b2eb5187f4bd9108001a08f36a1330f8ea44418653da812174062"],
  ["scripts/verification-evidence.mjs", "fe1d9357bd1d91b44f43635508e3bac839966f92c194a50cc11c8e50c7a03725"],
  ["templates/cla.yaml", "7330ffa42b9a514642b4c59755164fe8d612661d4c216590fc24d991f80c045b"],
];
const LOCAL_CHECKER_PATH = "scripts/check_release_readiness.mjs";
const MAX_CORE_BYTES = 262_144;
const MAX_CHECKER_BYTES = 524_288;
const FETCH_TIMEOUT_MILLISECONDS = 30_000;
const repositoryUrl = new URL("../", import.meta.url);
const repositoryRoot = fileURLToPath(repositoryUrl);
const packageUrl = process.env.REALLYME_RELEASE_READINESS_ROOT === undefined
  ? new URL("../.release-readiness/", import.meta.url)
  : pathToFileURL(`${resolve(process.env.REALLYME_RELEASE_READINESS_ROOT)}${sep}`);
const packageCoreUrl = new URL("core.mjs", packageUrl);
const officialRunnerUrl = new URL("scripts/run-consumer-check.mjs", packageUrl);

const fail = (message) => {
  console.error(`pinned release readiness failed: ${message}`);
  process.exit(1);
};

const sha256 = (value) => createHash("sha256").update(value).digest();

const readBoundedRegularFile = (path, maximumBytes, label) => {
  if (!Number.isInteger(constants.O_NOFOLLOW)) {
    fail("this platform cannot enforce no-follow file reads");
  }
  let descriptor;
  try {
    // Nonblocking opens let us reject special files without waiting on a FIFO.
    descriptor = openSync(new URL(path, repositoryUrl),
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const status = fstatSync(descriptor);
    if (!status.isFile()) {
      fail(`${label} must be a regular file`);
    }
    if (!Number.isSafeInteger(status.size) || status.size <= 0 || status.size > maximumBytes) {
      fail(`${label} size is outside the accepted boundary`);
    }
    // Keep the validated descriptor and one extra byte to detect growth. A
    // replaced path cannot redirect this read or cause an unbounded allocation.
    const buffer = Buffer.alloc(status.size + 1);
    let totalLength = 0;
    while (totalLength < buffer.length) {
      const bytesRead = readSync(descriptor, buffer, totalLength, buffer.length - totalLength, null);
      if (bytesRead === 0) {
        break;
      }
      totalLength += bytesRead;
      if (totalLength > status.size) {
        fail(`${label} size is outside the accepted boundary`);
      }
    }
    if (totalLength !== status.size) {
      fail(`${label} size is outside the accepted boundary`);
    }
    return buffer.subarray(0, totalLength);
  } finally {
    if (descriptor !== undefined) {
      closeSync(descriptor);
    }
  }
};

const supportedArguments = new Set([
  "--check-pins",
  "--print-commit",
  "--refresh-checker-pin",
  "--verify-upstream",
  "--generated-freshness",
  "--policy-only",
  "--release-packages",
]);
const arguments_ = new Set();
for (const argument of process.argv.slice(2)) {
  if (!supportedArguments.has(argument) || arguments_.has(argument)) {
    fail("unsupported or duplicate argument");
  }
  arguments_.add(argument);
}
if (arguments_.has("--print-commit")) {
  if (arguments_.size !== 1) {
    fail("printing the package commit cannot be combined with checks");
  }
  console.log(RELEASE_READINESS_COMMIT);
  process.exit(0);
}
const refreshCheckerPin = arguments_.has("--refresh-checker-pin");
if (refreshCheckerPin && arguments_.size !== 1) {
  fail("checker pin refresh cannot be combined with checks");
}
if (
  arguments_.has("--check-pins") &&
  (arguments_.has("--generated-freshness") || arguments_.has("--policy-only") ||
    arguments_.has("--release-packages"))
) {
  fail("pin-only verification cannot be combined with policy modes");
}
// CI must detect stale policy pins, never silently approve changed policy.
if (refreshCheckerPin && process.env.CI !== undefined) {
  fail("checker pin refresh is a local review operation and is forbidden in CI");
}

const expectedDigest = Buffer.from(RELEASE_READINESS_CORE_SHA256, "hex");
if (expectedDigest.length !== 32) {
  fail("configured core digest is invalid");
}
const expectedCheckerDigest = Buffer.from(LOCAL_CHECKER_SHA256, "hex");
if (expectedCheckerDigest.length !== 32) {
  fail("configured local checker digest is invalid");
}

let localCore;
let localChecker;
try {
  localChecker = readBoundedRegularFile(LOCAL_CHECKER_PATH, MAX_CHECKER_BYTES, "local checker");
  localCore = readBoundedRegularFile(packageCoreUrl, MAX_CORE_BYTES, "package core");
  for (const [url, maximum, label, digest] of [
    [officialRunnerUrl, MAX_CORE_BYTES, "package runner", RELEASE_READINESS_RUNNER_SHA256],
    [new URL("package.json", packageUrl), MAX_CORE_BYTES, "package manifest", RELEASE_READINESS_PACKAGE_SHA256],
    ...RELEASE_READINESS_SUPPORT_FILES.map(([path, digest]) => [
      new URL(path, packageUrl), MAX_CORE_BYTES, `package ${path}`, digest,
    ]),
  ]) {
    if (!timingSafeEqual(sha256(readBoundedRegularFile(url, maximum, label)), Buffer.from(digest, "hex"))) {
      fail(`${label} does not match the reviewed upstream pin`);
    }
  }
} catch {
  fail("release readiness inputs are missing or inaccessible");
}
if (!timingSafeEqual(sha256(localCore), expectedDigest)) {
  fail("package core does not match the reviewed upstream pin");
}

// The official runner supplies the canonical core URL. Never import a
// different module just because its path was provided in the environment.
const suppliedCoreUrl = process.env.RELEASE_READINESS_CORE_URL;
if (suppliedCoreUrl !== undefined) {
  const expectedCoreUrl = pathToFileURL(realpathSync(packageCoreUrl)).href;
  if (suppliedCoreUrl !== expectedCoreUrl) {
    fail("supplied core URL does not identify the authenticated package core");
  }
}

if (refreshCheckerPin) {
  try {
    const source = readBoundedRegularFile(import.meta.url, MAX_CHECKER_BYTES, "runner").toString("utf8");
    const declaration = /const LOCAL_CHECKER_SHA256 =\n  "[0-9a-f]{64}";/gu;
    if ([...source.matchAll(declaration)].length !== 1) {
      fail("local checker pin declaration is missing or ambiguous");
    }
    const updated = source.replace(
      declaration,
      `const LOCAL_CHECKER_SHA256 =\n  "${sha256(localChecker).toString("hex")}";`,
    );
    if (updated !== source) {
      // The replacement has the same fixed width; do not truncate the runner
      // or follow a symlink substituted after its contents were validated.
      writeFileSync(new URL(import.meta.url), updated, {
        flag: constants.O_WRONLY | constants.O_NOFOLLOW,
      });
    }
  } catch {
    fail("local checker pin could not be refreshed");
  }
  console.log("local checker pin refreshed; review the checker and pin diff together");
  process.exit(0);
}

if (!timingSafeEqual(sha256(localChecker), expectedCheckerDigest)) {
  fail("local checker does not match the reviewed repository policy pin; after reviewing the policy change, run node scripts/run_pinned_release_readiness.mjs --refresh-checker-pin");
}

const verifyUpstream = async () => {
  let response;
  try {
    response = await fetch(RELEASE_READINESS_CORE_URL, {
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MILLISECONDS),
    });
  } catch {
    fail("pinned upstream core could not be fetched");
  }
  if (!response.ok || response.body === null) {
    fail("pinned upstream core returned an invalid response");
  }

  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    if (!/^[1-9][0-9]*$/u.test(contentLength)) {
      fail("pinned upstream core returned an invalid content length");
    }
    const parsedLength = Number.parseInt(contentLength, 10);
    if (!Number.isSafeInteger(parsedLength) || parsedLength <= 0 || parsedLength > MAX_CORE_BYTES) {
      fail("pinned upstream core length is outside the accepted boundary");
    }
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalLength = 0;
  while (true) {
    let result;
    try {
      result = await reader.read();
    } catch {
      fail("pinned upstream core response could not be read");
    }
    if (result.done) {
      break;
    }
    const chunk = result.value;
    if (!(chunk instanceof Uint8Array) || chunk.length > MAX_CORE_BYTES - totalLength) {
      fail("pinned upstream core exceeds the accepted boundary");
    }
    chunks.push(chunk);
    totalLength += chunk.length;
  }
  if (totalLength === 0) {
    fail("pinned upstream core is empty");
  }
  const upstreamCore = Buffer.concat(chunks, totalLength);
  if (!timingSafeEqual(sha256(upstreamCore), expectedDigest)) {
    fail("pinned upstream core digest does not match the reviewed commit");
  }
  if (
    localCore.length !== upstreamCore.length ||
    !timingSafeEqual(localCore, upstreamCore)
  ) {
    fail("package core bytes do not match the pinned upstream core");
  }
};

if (arguments_.has("--verify-upstream")) {
  await verifyUpstream();
}

if (arguments_.has("--check-pins")) {
  console.log("release readiness pins verified");
  process.exit(0);
}

const checkerArguments = [...arguments_].filter((argument) =>
  argument === "--generated-freshness" || argument === "--policy-only" || argument === "--release-packages",
);
const checker = spawnSync(process.execPath, [fileURLToPath(officialRunnerUrl), ...checkerArguments], {
  cwd: repositoryRoot,
  env: {
    ...process.env,
    RELEASE_READINESS_PUBLIC_REPO: process.env.RELEASE_READINESS_PUBLIC_REPO ?? "true",
  },
  stdio: "inherit",
});
if (checker.error !== undefined) {
  fail("official release readiness runner could not be started");
}
if (!Number.isInteger(checker.status)) {
  fail("local release readiness checker ended without a deterministic status");
}
process.exit(checker.status);
