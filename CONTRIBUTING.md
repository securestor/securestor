# Contributing to SecureStor

Bug reports, ideas, documentation and code are welcome.

- **Bugs**: [open an issue](https://github.com/securestor/securestor/issues/new/choose)
  with the version, what you did, what you expected and what happened.
- **Ideas and questions**: [start a discussion](https://github.com/securestor/securestor/discussions).
  Please discuss larger changes there before you write them.
- **Security problems**: never in public. See [SECURITY.md](SECURITY.md).

## Before your first pull request

There is no contributor agreement to sign. You keep your copyright, and your
contribution is licensed under the [Apache License 2.0](LICENSE), like the rest of
this repository. That license also allows its use in the paid editions.

Sign off every commit. With this line you confirm the
[Developer Certificate of Origin](DCO): that you wrote the change, or may pass it
on under this license.

```bash
git commit -s -m "Fix the typo"     # adds: Signed-off-by: Your Name <you@example.com>
git rebase --signoff origin/main    # adds it to all commits of your branch
```

Name and email must be those of the commit's author; Git takes both from your
settings. They stay public in the history. CI checks the line.

Only contribute what you wrote yourself or are allowed to pass on, and name the
source and license of anything you copied.

## Set up

You need Go (the version in [go.mod](go.mod)), Node.js 20 or later, and Docker with
Compose v2.

```bash
git clone https://github.com/securestor/securestor.git
cd securestor
./scripts/init-secrets.sh                          # passwords for your own installation
docker compose --env-file .env.compose up -d       # everything, built from your checkout
```

The interface is at http://localhost:3000 and the API at http://localhost:8080.
[LOCAL.md](LOCAL.md) describes how to rebuild and test one part.

## Test

```bash
go vet ./cmd/... ./internal/...
go test ./cmd/... ./internal/...
cd frontend && npm ci && npm run lint -- --quiet && npm test
```

Tests that need PostgreSQL are skipped unless `TEST_DATABASE_URL` is set. This runs
them too, each package in a new database that is dropped afterwards:

```bash
export TEST_DATABASE_URL='postgres://user:password@localhost:5432/postgres?sslmode=disable'
go test -exec "$PWD/scripts/with-test-database.sh" ./cmd/... ./internal/...
```

Use a PostgreSQL server made for tests, never one with real data.

## What a good change looks like

- One topic per pull request, with a test that fails without it.
- Go code formatted with `gofmt`; comments say why, not what.
- Every query on data of a tenant is limited to that tenant, and every new
  route says who may call it.
- Database changes are a new numbered pair of files in
  `internal/database/schema/`. Files that were released are never changed.
- Documentation changes together with the behaviour it describes.
- No passwords, keys, `.env` files or customer data, not even in tests.

## Editions

This repository is the open-source core. Paid features are developed
separately and plug in through `internal/extension` and
`frontend/src/extension`. Nothing here may depend on them. [README.md](README.md#editions)
lists what is in which edition.
