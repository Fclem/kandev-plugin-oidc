import { createHash, createPublicKey, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const repository = "kdlbs/kandev-plugin-oidc";
const gitSHA = /^[a-f0-9]{40}$/;
const sha256 = /^[a-f0-9]{64}$/;
const stableVersion = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const providerID = /^(?:[1-9]\d*)$/;
const maxArchiveBytes = 50 * 1024 * 1024;
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

function check(ok, error) {
  if (!ok) throw new Error(error);
}

function approvalFromEnvelope({ approval, key, keyDigest }) {
  check(approval.length < 65_536 && sha256.test(keyDigest ?? ""), "release-team approval and key pin are required");
  const signer = key?.type === "public" ? key : createPublicKey(key);
  check(signer.asymmetricKeyType === "ed25519" && hash(signer.export({ type: "spki", format: "der" })) === keyDigest,
    "release approval signer does not match the independent key pin");
  const envelope = JSON.parse(approval);
  const payload = Buffer.from(envelope.payload, "base64");
  const signature = Buffer.from(envelope.signature, "base64");
  check(signature.length === 64 && verify(null, payload, signer, signature), "invalid release approval signature");
  return JSON.parse(payload.toString("utf8"));
}

function verifyHostApproval(record) {
  check(sha256.test(record.hostManifestSHA256) && sha256.test(record.floorSHA256) &&
    sha256.test(record.v2Smoke?.provenanceSHA256) && sha256.test(record.preV2Smoke?.provenanceSHA256) &&
    record.v2Smoke.provenanceSHA256 !== record.preV2Smoke.provenanceSHA256,
    "signed host manifest, floor and both verified host provenance receipts are required");
  check(stableVersion.test(record.minimum) && stableVersion.test(record.predecessor) &&
    record.v2Smoke.stamp === `v${record.minimum}` && record.preV2Smoke.stamp === `v${record.predecessor}` &&
    record.v2Smoke.archiveSHA256 === record.archiveSHA256 && record.preV2Smoke.archiveSHA256 === record.archiveSHA256 &&
    record.v2Smoke.outcome === "signed-in" && record.preV2Smoke.outcome === "version-rejected" &&
    record.authentikSmoke?.outcome === "signed-in" && record.authentikSmoke?.archiveSHA256 === record.archiveSHA256 &&
    sha256.test(record.authentikSmoke?.receiptSHA256), "smoke outcomes do not bind the exact approved archive and Stable hosts");
}

export async function requestPromotion({ trigger, destination, tagCommit, artifactID, archive, approval, key, keyDigest, submit, now = Date.now() }) {
  check(trigger === "tag" || trigger === "manual", "promotion must come from a tag or manual role");
  check(Buffer.isBuffer(archive) && archive.length > 0 && archive.length <= maxArchiveBytes, "bounded staged archive is required");
  const record = approvalFromEnvelope({ approval, key, keyDigest });
  check(record.kind === "oidc-release-approval" && record.schema === 1 && record.repository === repository &&
    stableVersion.test(record.version) && destination === `v${record.version}` && record.tag === destination &&
    gitSHA.test(tagCommit ?? "") && record.tagCommit === tagCommit && record.sourceCommit === tagCommit &&
    providerID.test(artifactID ?? "") && record.artifactID === artifactID && record.archiveSHA256 === hash(archive),
    "approval does not bind this staged artifact, repository, tag and commit");
  const expires = Date.parse(record.expiresAt);
  check(Number.isFinite(expires) && expires > now, "release approval has expired");
  verifyHostApproval(record);
  check(typeof submit === "function", "protected release authority is not configured");
  const result = await submit({ trigger, destination, tagCommit, artifactID, archive, approval });
  check(result?.immutable === true && result.repository === repository && result.tag === destination &&
    result.tagCommit === tagCommit && result.archiveSHA256 === record.archiveSHA256 &&
    providerID.test(result.draftID ?? "") && providerID.test(result.assetID ?? ""),
    "broker did not confirm the exact immutable release; do not retry an unresolved mutation");
  return result;
}

function protectedOrigin(value) {
  check(value, "protected release authority is not configured");
  const url = new URL(value);
  check(url.protocol === "https:" && url.origin === value, "protected release authority must use a pinned HTTPS origin");
  return url;
}

function brokerClient(env) {
  const origin = protectedOrigin(env.SSO_RELEASE_AUTHORITY_ORIGIN);
  const audience = env.SSO_RELEASE_AUTHORITY_AUDIENCE;
  const tokenURL = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL ?? "");
  check(audience && env.ACTIONS_ID_TOKEN_REQUEST_TOKEN && tokenURL.protocol === "https:",
    "only the protected Actions role can request release promotion");
  tokenURL.searchParams.set("audience", audience);
  return async ({ trigger, destination, tagCommit, artifactID, archive, approval }) => {
    const tokenResponse = await fetch(tokenURL, { redirect: "error", signal: AbortSignal.timeout(10_000),
      headers: { authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` } });
    check(tokenResponse.ok, "Actions role identity is unavailable");
    const { value } = await tokenResponse.json();
    check(typeof value === "string" && value, "Actions role identity is empty");
    const body = new FormData();
    body.set("binding", JSON.stringify({ repository, trigger, destination, tagCommit, artifactID }));
    body.set("approval", new Blob([approval], { type: "application/json" }), "approval.json");
    body.set("archive", new Blob([archive], { type: "application/gzip" }), "candidate.tar.gz");
    const response = await fetch(new URL("/v1/promotion", origin), { method: "POST", body, redirect: "error",
      signal: AbortSignal.timeout(120_000), headers: { authorization: `Bearer ${value}` } });
    check(response.ok, `release authority refused or did not confirm the operation (HTTP ${response.status}); reconcile before retry`);
    return response.json();
  };
}

async function main() {
  const [trigger, destination, tagCommit, artifactID, archivePath, approvalPath] = process.argv.slice(2);
  check(process.argv.length === 8 && process.env.SSO_RELEASE_TEAM_KEY,
    "Usage: promote-release.mjs TRIGGER TAG TAG_COMMIT ARTIFACT_ID ARCHIVE APPROVAL (pinned release-team key required)");
  const [archive, approval, key] = await Promise.all([readFile(archivePath), readFile(approvalPath), readFile(process.env.SSO_RELEASE_TEAM_KEY)]);
  const result = await requestPromotion({ trigger, destination, tagCommit, artifactID, archive, approval, key,
    keyDigest: process.env.SSO_RELEASE_TEAM_KEY_SHA256, submit: brokerClient(process.env) });
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => { console.error(`promotion gate closed: ${error.message}`); process.exitCode = 1; });
}
