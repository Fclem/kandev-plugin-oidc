import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { requestPromotion } from "./promote-release.mjs";

const hash = (value) => createHash("sha256").update(value).digest("hex");
const repository = "kdlbs/kandev-plugin-oidc";
const commit = "c".repeat(40);
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const keyDigest = hash(publicKey.export({ type: "spki", format: "der" }));
const archive = Buffer.from("disposable staged bytes, never rebuilt by promotion");
const archiveSHA256 = hash(archive);
const now = Date.parse("2026-11-28T15:00:00Z");

function signed(document) {
  const payload = Buffer.from(JSON.stringify(document));
  return Buffer.from(JSON.stringify({ payload: payload.toString("base64"), signature: sign(null, payload, privateKey).toString("base64") }));
}

function fixture(trigger) {
  const uploads = [];
  const document = { schema: 1, kind: "oidc-release-approval", repository, version: "0.1.0", tag: "v0.1.0", tagCommit: commit,
    sourceCommit: commit, artifactID: "42", archiveSHA256, expiresAt: "2026-11-28T16:00:00Z", hostManifestSHA256: hash("hosts"),
    floorSHA256: hash("floor"), minimum: "1.2.0", predecessor: "1.1.0",
    v2Smoke: { stamp: "v1.2.0", outcome: "signed-in", archiveSHA256, provenanceSHA256: hash("v2 verified receipt") },
    preV2Smoke: { stamp: "v1.1.0", outcome: "version-rejected", archiveSHA256, provenanceSHA256: hash("pre-v2 verified receipt") },
    authentikSmoke: { outcome: "signed-in", archiveSHA256, receiptSHA256: hash("authentik receipt") } };
  return { document, uploads, request: {
    trigger, destination: "v0.1.0", tagCommit: commit, artifactID: "42", archive, now, key: publicKey, keyDigest,
    async submit(operation) {
      uploads.push(operation);
      return { repository, tag: operation.destination, tagCommit: operation.tagCommit, archiveSHA256: hash(operation.archive),
        draftID: "1000", assetID: "2000", immutable: true };
    },
  } };
}

for (const trigger of ["tag", "manual"]) {
  test(`${trigger} requests the exact staged bytes and immutable destination`, async () => {
    const { document, request, uploads } = fixture(trigger);
    const result = await requestPromotion({ ...request, approval: signed(document) });
    assert.equal(result.immutable, true);
    assert.equal(uploads.length, 1);
    assert.deepEqual(uploads[0].archive, archive);
    assert.equal(uploads[0].artifactID, "42");
  });

  test(`${trigger} rejects an altered artifact or another destination on the same commit before upload`, async () => {
    const { document, request, uploads } = fixture(trigger);
    const approved = { ...request, approval: signed(document) };
    for (const change of [{ destination: "v0.2.0" }, { tagCommit: "d".repeat(40) }, { artifactID: "43" }, { archive: Buffer.from("rebuilt") }]) {
      await assert.rejects(requestPromotion({ ...approved, ...change }), /does not bind/);
    }
    await assert.rejects(requestPromotion({ ...approved, keyDigest: hash("different key") }), /independent key pin/);
    assert.deepEqual(uploads, []);
  });

  test(`${trigger} refuses missing, unrelated or unbound host evidence and unconfirmed results`, async () => {
    const { document, request, uploads } = fixture(trigger);
    for (const change of [{ hostManifestSHA256: null }, { v2Smoke: { stamp: "v1.2.0" } },
      { preV2Smoke: { ...document.preV2Smoke, archiveSHA256: hash("wrong smoke archive") } }, { authentikSmoke: null }]) {
      await assert.rejects(requestPromotion({ ...request, approval: signed({ ...document, ...change }) }), /host.*required|smoke outcomes/);
    }
    assert.deepEqual(uploads, []);
    await assert.rejects(requestPromotion({ ...request, approval: signed(document), submit: undefined }), /not configured/);
    await assert.rejects(requestPromotion({ ...request, approval: signed(document), submit: () => ({ immutable: false }) }), /do not retry/);
  });
}
