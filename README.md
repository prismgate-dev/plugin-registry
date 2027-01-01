# PrismGate Plugin Registry

Automated, signed plugin registry and static security scanner (SAST) for [PrismGate](https://github.com/prismgate-dev/PrismGate).

## Distribution Endpoints

- **GitHub Pages (Primary)**:
  - Registry Index: `https://prismgate-dev.github.io/plugin-registry/registry.json`
  - Ed25519 Signature: `https://prismgate-dev.github.io/plugin-registry/registry.sig`
  - Public Key: `https://prismgate-dev.github.io/plugin-registry/public-key.pem`
- **jsDelivr CDN (Mirror)**:
  - Registry Index: `https://cdn.jsdelivr.net/gh/prismgate-dev/plugin-registry@gh-pages/registry.json`
  - Ed25519 Signature: `https://cdn.jsdelivr.net/gh/prismgate-dev/plugin-registry@gh-pages/registry.sig`

## How It Works

1. **Automated Discovery**:
   - **Official Plugins**: Discovered from `org:prismgate-dev topic:prismgate-official-plugin archived:false` matching `prismgate-dev/prismgate-plugin-<id>`. After this repository rebuilds, the signed `registry.json` is what PrismGate clients install from.
   - **Community Plugins**: Discovered from `topic:prismgate-plugin archived:false`, strictly excluding `prismgate-dev` repos, `prismgate-official-plugin` topics, and official plugin IDs to ensure zero overlap.
2. **Plugin Onboarding**:
   - Community authors publish a **public** GitHub repository that contains `package.json` + `prism-plugin.json`, then add the topic `prismgate-plugin`. The next registry build (push to `main`, the 15-minute schedule, `plugin-updated` dispatch, or manual `workflow_dispatch`) indexes that repository. No pull request to this registry is required for discovery.
   - Official plugins live in `prismgate-dev/prismgate-plugin-<id>`, carry the topic `prismgate-official-plugin`, and are distributed only through this repository's signed index (`registry.json` + `registry.sig`).
   - Clients also search GitHub for `topic:prismgate-plugin` as a live fallback, but verified/official install metadata comes from the signed registry.
3. **Integrity & Validation**:
   - Resolves the latest 40-char commit SHA on each repository's default branch.
   - Fetches and validates `package.json`, `prism-plugin.json`, `icon.svg` (≤ 16 KiB safe SVG), `CHANGELOG.md` (recent 2 versions ≤ 16 KiB), and all files declared in `package.json.files`.
   - Computes `bundleSha256` identically to PrismGate's `bundleDigest` (`<name>\0<content>\0` over sorted files).
4. **Built-in SAST Security Scanner**:
   - **High (`block`)**: `eval(`, `new Function`, `node:vm`/`vm`, `node:worker_threads`/`worker_threads`, and `node:child_process`/`child_process` without declared `permissions.cli`.
   - **Medium (`warn`)**: `node:fs`/`fs` when `permissions.filesystem === 'none'`, direct access to sensitive environment variables (`GITHUB_TOKEN`, `OPENAI_API_KEY`, `AWS_*`), undeclared external HTTPS domains outside `permissions.network`, and suspicious long Base64 payloads (> 2000 chars).
   - Community plugins with `security.level === 'block'` are excluded from `community` and recorded in `blocked` for audit transparency.
5. **Ed25519 Cryptographic Signing**:
   - Every build signs the exact UTF-8 bytes of `dist/registry.json` using the repository's Ed25519 signing key (`keyId: prismgate-official-2026`), producing `dist/registry.sig`.
   - CI runs an offline signature verification check against `public-key.pem` before publishing to `gh-pages` and GitHub Pages.

## Local Usage

```bash
# Unit tests for code-plugin detection and capability checks
npm test

# Build unsigned preview (or set REGISTRY_SIGNING_KEY to sign)
GITHUB_TOKEN=... node scripts/build-registry.mjs

# Verify signature offline
node scripts/verify-registry.mjs
```
