# Schema migrations

Version 1 is the baseline in `../migrations.go`. It is frozen: changing it
fails `TestBaselineIsFrozen` and refuses to start against a database that
already applied it.

Every later schema change is a numbered pair of files here:

    0002_add_widget_owner.up.sql     applied by `migrate up` (and at server start)
    0002_add_widget_owner.down.sql   applied by `migrate down`

Rules:

- Create the pair with `go run ./cmd/migrate create add_widget_owner`, which
  picks the next number. Never reuse or reorder a number.
- Never edit a file after it has been applied anywhere: the checksum in
  `schema_migrations` will no longer match and migration stops. Add a new
  version instead.
- Each file runs in one transaction. A script that cannot (for example
  `CREATE INDEX CONCURRENTLY`) starts with the line `-- migrate:no-transaction`.
- Write the down script so that up, down, up works; the integration test runs
  that cycle for every version.
- New tables with a `tenant_id UUID` column get row-level security
  automatically after each run; there is no need to add policies here.
  A table that names its tenant differently gets none, and a test fails: add
  the column too (a generated one if needed, see 0029).
