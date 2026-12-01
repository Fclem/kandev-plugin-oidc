import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyFloor, makeReceipt } from "./stage-candidate.mjs";

const manifest = 'id: kandev-plugin-oidc\nversion: "0.1.0"\nmin_kandev_version: "0.120.0"\n';
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const recordBytes = Buffer.from(JSON.stringify({ schema: 1, id: "fixture-floor", firstStableVersion: "0.120.0" }));
const signature = sign(null, recordBytes, privateKey);
const approvedDigest = createHash("sha256").update(recordBytes).digest("hex");
const trusted = { recordBytes, signature, approvedDigest, approvedId: "fixture-floor", publicKey: publicKey.export({ type: "spki", format: "pem" }) };

test("requires the active independently pinned signed record and matching manifest", () => {
  assert.deepEqual(verifyFloor(trusted, manifest), {
    floor: { id: "fixture-floor", sha256: approvedDigest, minimum: "0.120.0" },
    plugin: "kandev-plugin-oidc", version: "0.1.0",
  });
  assert.throws(() => verifyFloor({ ...trusted, approvedDigest: undefined }, manifest), /pinned active floor/);
  assert.throws(() => verifyFloor({ ...trusted, approvedDigest: "a".repeat(64) }, manifest), /pinned digest/);
  assert.throws(() => verifyFloor({ ...trusted, approvedId: "superseded-record" }, manifest), /approved Stable/);
  assert.throws(() => verifyFloor({ ...trusted, signature: Buffer.alloc(64) }, manifest), /signature/);
  assert.throws(() => verifyFloor(trusted, manifest.replace("0.120.0", "0.119.0")), /approved Stable floor/);
  assert.throws(() => verifyFloor(trusted, manifest.split("min_kandev_version:")[0]), /approved Stable floor/);
  assert.throws(() => verifyFloor(trusted, `${manifest}min_kandev_version: "0.119.0"\n`));
});

test("binds verified read-back bytes to the staged artifact and exact source", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "oidc-candidate-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const archivePath = join(dir, "original.tar.gz");
  const downloadedPath = join(dir, "retrieved.tar.gz");
  const bytes = Buffer.from("disposable candidate bytes");
  await Promise.all([writeFile(archivePath, bytes), writeFile(downloadedPath, bytes)]);
  const approval = verifyFloor(trusted, manifest);
  const args = { archivePath, downloadedPath, sourceCommit: "a".repeat(40), artifactID: "42" };
  assert.deepEqual(await makeReceipt(approval, args), {
    schema: 1, repository: "kdlbs/kandev-plugin-oidc", ...approval,
    sourceCommit: args.sourceCommit, artifactID: "42", archiveSHA256: createHash("sha256").update(bytes).digest("hex"),
  });
  await assert.rejects(makeReceipt(approval, { ...args, artifactID: "" }), /artifact ID/);
  await writeFile(downloadedPath, "different bytes for the same version");
  await assert.rejects(makeReceipt(approval, args), /bytes differ/);
});
