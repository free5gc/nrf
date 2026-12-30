# PostgreSQL backend

PostgreSQL implements the complete `db.NrfDbOperation` interface in
`internal/db/postgresql`. Business code and generated mocks use the same
interface as MongoDB.

## Configuration and startup

Create a database and a login with permission to create tables and indexes in
its schema, then merge [the example](../config/db.postgresql.example.yaml) into
the existing NRF configuration:

```yaml
configuration:
  db:
    type: postgresql
    postgresql:
      url: postgres://nrf:change-me@127.0.0.1:5432/free5gc?sslmode=disable
```

The URL supplies the database name, credentials and pgx connection options.
The example disables TLS for a local database; use the deployment's TLS settings
for remote connections. The new block has precedence over legacy MongoDB
configuration. Missing or invalid PostgreSQL configuration fails without falling
back to MongoDB. An absent `db` block retains the existing MongoDB fallback.

Each instance owns an independent pgx pool. Startup connects and transactionally
creates both tables and indexes from the embedded `schema.sql`; it does
not create the database. An advisory transaction lock serializes initialization
within a schema. Connection/schema errors close the pool and fail startup.
The URL's `search_path` can select a dedicated schema. Shutdown closes the pool
after NRF workers stop and preserves all stored records.

## Persistence and compatibility

- `nrf_profiles` and `nrf_subscriptions` store text primary keys
  and JSONB objects. Unknown fields and explicit JSON nulls survive round trips;
  no MongoDB types or query maps cross the interface.
- Type-only OAuth lookups select the lowest internal identity sequence number.
  Heartbeats and profile updates retain this number. Existing installations
  need permission to alter the profile table on first upgrade. Old rows get a
  stable order during migration because their original registration order was
  never stored. The sequence number does not appear in the profile JSON.
- Profile PUT performs an atomic top-level merge. Its existed flag comes from a
  private revision counter, so concurrent registration preserves 201/200
  decisions. This counter is never returned in documents.
- JSON Patch locks the document, applies the existing JSON Patch library, then
  merges top-level fields. This deliberately retains the Mongo implementation's
  top-level remove behavior. Patch-stage errors remain `db.PatchError`; readback
  errors remain ordinary database errors.
- Deregistration checks the deletion count after decoding the profile.
- Subscription primary keys reject duplicates without updating the original
  document. All seven notification match conditions are implemented in SQL.
- NF instance links are derived from profiles ordered by instance ID.
- Discovery evaluates the existing 33 parameters in PostgreSQL, including
  same-element array matches, first/multiple-value behavior, string ranges,
  missing-field allowances and REGISTERED-only results. All values and JSON
  paths are bound parameters. Existing complex-query quirks are retained:
  atoms use their JSON-encoded values; unsupported DNF/type-specific/negative
  forms still return database errors. Invalid complex TAI and external group
  identity retain `db.InvalidQueryError`. This backend does not redesign the
  existing complex-query API.
- Heartbeat claims use a locked candidate with `SKIP LOCKED` and a single
  `UPDATE/DELETE ... RETURNING`. They preserve per-timer deadlines, suspension
  ownership and protection by fresh heartbeats. Timer enumeration retains
  distinct values, including flattened legacy arrays.

The schema is initialized idempotently. Switching the backend selects a separate
registry; copying existing MongoDB records is a separate migration operation.
PostgreSQL 17 is exercised in CI.

## Verification

```sh
POSTGRESQL_URL='postgres://nrf:password@127.0.0.1:5432/nrf_test?sslmode=disable' \
MONGODB_URL='mongodb://127.0.0.1:27017' go test -vet=all ./...
go generate ./internal/db
git diff --exit-code -- internal/db/mocks/mock_db.go
golangci-lint run ./...
```

Use an isolated PostgreSQL test database whose login can create/drop schemas.
Tests create random `nrf_test_*` schemas, close their pools and drop only their
own schemas. Without `POSTGRESQL_URL` they explicitly skip. The common contract
also runs all discovery fixtures against MongoDB when `MONGODB_URL` is set.
Additional PostgreSQL tests cover restart persistence, independent pools/schemas,
cancellation, concurrent PUT/subscription writes and exclusive heartbeat
claims. CI supplies both PostgreSQL 17 and MongoDB 7.

Full free5gc `test.sh` and DB export comparisons still require the separate
free5gc integration environment. The NRF contract tests do not replace them.

Implementation references: [PostgreSQL JSON operations](https://www.postgresql.org/docs/17/functions-json.html),
[row locking](https://www.postgresql.org/docs/17/sql-select.html#SQL-FOR-UPDATE-SHARE),
and [pgxpool](https://pkg.go.dev/github.com/jackc/pgx/v5/pgxpool).
