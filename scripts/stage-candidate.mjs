import { createHash, createPublicKey, verify } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parse } from "yaml";

const sha256 = /^[a-f0-9]{64}$/;
const gitSHA = /^[a-f0-9]{40}$/;
const stableVersion = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const idPattern = /^[A-Za-z0-9_.-]{1,128}$/;

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function verifyFloor({ recordBytes, signature, publicKey, approvedId, approvedDigest }, manifest) {
  if (!idPattern.test(approvedId ?? "") || !sha256.test(approvedDigest ?? "")) {
    throw new Error("An independently pinned active floor record is required");
  }
  if (recordBytes.length > 16_384 || digest(recordBytes) !== approvedDigest) {
    throw new Error("The floor record does not match the independently pinned digest");
  }
  const key = createPublicKey(publicKey);
  if (key.asymmetricKeyType !== "ed25519" || signature.length !== 64 || !verify(null, recordBytes, key, signature)) {
    throw new Error("The floor record signature is not valid for the release-team key");
  }
  const { schema, id, firstStableVersion } = JSON.parse(recordBytes.toString("utf8"));
  if (schema !== 1 || id !== approvedId || typeof firstStableVersion !== "string" || !stableVersion.test(firstStableVersion)) {
    throw new Error("The floor record does not identify an approved Stable release");
  }
  const { id: plugin, version, min_kandev_version: minimum } = parse(manifest, { maxAliasCount: 0 });
  if (plugin !== "kandev-plugin-oidc" || typeof version !== "string" || !stableVersion.test(version) || minimum !== firstStableVersion) {
    throw new Error("The candidate manifest does not declare the approved Stable floor");
  }
  return { floor: { id, sha256: approvedDigest, minimum }, plugin, version };
}

async function hashArchive(path) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest("hex");
}

export async function makeReceipt(floor, { sourceCommit, artifactID, archivePath, downloadedPath }) {
  if (!gitSHA.test(sourceCommit ?? "") || !/^[1-9]\d*$/.test(artifactID ?? "")) {
    throw new Error("Candidate receipt requires an exact source commit and staged artifact ID");
  }
  const [original, staged] = await Promise.all([hashArchive(archivePath), hashArchive(downloadedPath)]);
  if (original !== staged) throw new Error("Read-back staged archive bytes differ from the build");
  return { schema: 1, repository: "kdlbs/kandev-plugin-oidc", ...floor, sourceCommit, artifactID, archiveSHA256: staged };
}

async function run(args, env) {
  const [mode, record, sig, key, manifest, archivePath, downloadedPath] = args;
  if ((mode !== "floor" || args.length !== 5) && (mode !== "receipt" || args.length !== 7)) {
    throw new Error("Usage: stage-candidate.mjs floor RECORD SIG KEY MANIFEST, or receipt RECORD SIG KEY MANIFEST ARCHIVE DOWNLOADED_ARCHIVE");
  }
  const [recordBytes, signature, publicKey, manifestYAML] = await Promise.all([readFile(record), readFile(sig), readFile(key), readFile(manifest, "utf8")]);
  const approval = verifyFloor({ recordBytes, signature, publicKey, approvedId: env.SSO_FLOOR_ID, approvedDigest: env.SSO_FLOOR_SHA256 }, manifestYAML);
  const output = mode === "floor" ? approval : await makeReceipt(approval, {
    sourceCommit: env.SSO_SOURCE_COMMIT,
    artifactID: env.SSO_ARTIFACT_ID,
    archivePath,
    downloadedPath,
  });
  process.stdout.write(`${JSON.stringify(output)}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  run(process.argv.slice(2), process.env).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
