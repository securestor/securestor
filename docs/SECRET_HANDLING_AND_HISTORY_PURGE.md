# Secret Handling and Git History Purge

## Policy

- Never commit passwords, API keys, private keys, certificates, authentication tokens, or environment files containing values.
- Commit only sanitized templates such as `.env.example` and `.env.production.example`.
- Store runtime credentials in an external secret manager, mounted Kubernetes Secret, Docker secrets, or host-protected files.
- Rotate a credential whenever it has existed in Git history, even if the history is later rewritten.
- Keep `.env*` local files, private keys, certificates, and `secrets/` directories out of the working tree or Git index.

## Pre-Commit and CI Prevention

Run this before a commit or in CI:

```bash
./scripts/check-sensitive-git-paths.sh
```

The check rejects sensitive environment, private-key, certificate, and secret-directory paths. The repository also defines broad ignore rules for these path classes.

## Rewriting History

A history rewrite is irreversible for the rewritten clone and coordination is required for every collaborator.

1. Inventory the repository and rotate credentials immediately:

   ```bash
   ./scripts/purge-sensitive-git-history.sh
   git ls-files
   ```

2. Remove the live secret file from the Git index while preserving the local file:

   ```bash
   git rm --cached -- .env
   git rm --cached -- frontend/.env 2>/dev/null || true
   git commit -m "Stop tracking local environment secrets"
   ./scripts/check-sensitive-git-paths.sh
   ```

3. Confirm no uncommitted work and no active deployment depends on the old Git object IDs. Install `git-filter-repo` only in an approved maintenance environment:

   ```bash
   python3 -m pip install --user git-filter-repo
   ```

4. Execute the rewrite. The script creates an external bundle backup outside the repository:

   ```bash
   ./scripts/purge-sensitive-git-history.sh --execute
   ```

5. Reclone or reset all clones. Verify reachable history and the current tree:

   ```bash
   git rev-list --objects --all | grep -E '(\.env($|\.)|\.jwt_token\.env|frontend/\.env|certs/|secrets/|\.pem$|\.key$|\.p12$|\.pfx$)' && exit 1 || true
   git ls-files | grep -E '(^|/)(\.env($|\.)|[^/]*\.(pem|key|p12|pfx|jks|crt|cer|der)$|secrets?(/|$)|certs(/|$))' && exit 1 || true
   ./scripts/check-sensitive-git-paths.sh
   ```

6. After release approval, force-push the rewritten branches and tags:

   ```bash
   git push --dry-run --force-with-lease --all origin
   git push --dry-run --force-with-lease --tags origin
   ./scripts/purge-sensitive-git-history.sh --execute --push
   ```

7. Inform collaborators to discard old clones. A collaborator must not merge or fetch old rewritten branches back into the new history.

## Enterprise Response Checklist

- Rotate database, Redis, JWT, encryption, API, OIDC, and signing credentials.
- Revoke any issued JWTs or API keys that cannot be proven to be separate from the exposed values.
- Replace certificates and private keys, then remove them from deployment artifacts and build caches.
- Search container registries, CI logs, release archives, and remote mirrors for copies.
- Document the incident and affected systems in the release evidence package.
- Require two-person approval for Git-history rewrites and force-pushes.
