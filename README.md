# gha-permission-minimizer

Audit GitHub Actions workflow token permissions and generate least-privilege recommendations.

## Why

Many repositories still rely on GitHub's default `GITHUB_TOKEN` permissions or broad `write-all` settings. This CLI helps you quickly:

- detect missing/overly broad `permissions` declarations,
- infer minimum scopes from common action/command usage patterns,
- produce a patch-ready recommendation file.

## Features (MVP)

- Scans `.github/workflows/*.yml` and `*.yaml`
- Flags risky patterns:
  - missing explicit permissions
  - `permissions: write-all`
- Infers recommended scopes from common patterns:
  - `actions/checkout` → `contents: read`
  - release publishing → `contents: write`
  - PR/issue comments → `pull-requests: write`, `issues: write`
  - OIDC login/auth actions → `id-token: write`
  - GHCR push patterns → `packages: write`
  - CodeQL usage → `security-events: write` (+ supporting reads)
- Optional patch output: `.github/permissions.recommended.yml`

---

## Quickstart

```bash
# 1) install
npm i -g gha-permission-minimizer

# 2) run in any repo
gha-permission-minimizer --repo .

# 3) output JSON
gha-permission-minimizer --repo . --format json

# 4) generate patch file
gha-permission-minimizer --repo . --patch --include-none
```

For local development:

```bash
git clone https://github.com/Axlirr/gha-permission-minimizer
cd gha-permission-minimizer
npm install
node src/cli.js --repo examples --patch --include-none
```

## Example output (text)

```text
## ci.yml
- ⚠️ No explicit permissions found. GitHub defaults may be broader than necessary.
- Explicit workflow permissions: none
- Suggested workflow permissions: {"contents":"read","id-token":"write"}
```

## Example patch file

```yaml
workflows:
  ci.yml:
    permissions:
      contents: read
      id-token: write
```

## Known limitations

- Rule-based inference (not full semantic execution).
- Recommendations should be validated by running your CI after applying changes.
- Some custom actions may need additional/manual scopes.

## License

MIT
