# Kandev OpenID Connect adapter

The adapter implements Kandev’s assertion-v2 sign-in protocol. It has no UI or standalone HTTP listener. The host owns account admission, group-to-role rules, and the callback URL. The adapter refuses requests without host-supplied v2 metadata.

Configure the issuer URL, client ID, and client secret in Kandev’s plugin settings. Configure the OIDC client as a confidential client with a query-mode authorization-code callback. Allow the exact redirect URI shown by Kandev:

```text
https://<canonical-kandev-origin>/api/v1/auth/sso/callback/kandev-plugin-oidc/oidc
```

Kandev’s approved issuer and authorization endpoint must match discovery exactly. The adapter uses PKCE S256, a one-use nonce and state, and signed ID token verification. UserInfo claims are used only for the same subject. The address and its verification flag are always taken from the same claim source.

## Local verification

Run `npm ci`, `go test ./...`, and `node --test scripts/*.test.mjs` with Go 1.26 and Node 24. Tests use disposable TLS IdPs and signing keys. No Kandev checkout is required to build the adapter or run its protocol tests.

Packaging requires a Kandev source checkout with `apps/backend` and `pluginsdk` at the exact `.kandev-tooling-ref` commit. It also requires the independently approved floor record. `make verify-package-host KANDEV_TOOLING=/path/to/apps/backend` verifies the host platform; `make verify-package` verifies all declared platforms. Neither command publishes or stages artifacts.

## Candidate staging

The manifest has no production minimum until the release team supplies the signed floor. Set `min_kandev_version` to the exact approved first Stable release enabling production v2 sign-in. Do not use the SDK baseline as an SSO floor.

The protected private staging repository calls `.github/workflows/candidate.yml` at an approved workflow SHA and supplies the exact source SHA in `source_commit`. Set `SSO_STAGING_REPOSITORY` at repository scope. In the protected `oidc-candidate` environment, independently provision the HTTPS record and signature URLs (`SSO_FLOOR_RECORD_URL`, `SSO_FLOOR_SIGNATURE_URL`), Ed25519 public key (`SSO_FLOOR_KEY_PEM`), currently approved record ID (`SSO_FLOOR_ID`) and SHA-256 (`SSO_FLOOR_SHA256`). The JSON record has `schema: 1`, `id`, and `firstStableVersion`; the detached signature is over its exact bytes. For local packaging, use `SSO_FLOOR_RECORD`, `SSO_FLOOR_SIGNATURE`, and `SSO_FLOOR_KEY` to point to local copies along with the pinned ID and digest.

The candidate job verifiably reads back the staged archive by artifact ID and issues a receipt binding its raw digest to the source and approved floor. There is no release, tag, or registry publishing workflow here.

`scripts/promote-release.mjs` is the release-authority client for tag and
manual roles. It submits the already staged archive and signed approval to
the protected authority; it has no direct GitHub release permission. Do
not wire it into a production trigger until the release-authority cutover
and provider rehearsal have passed.
