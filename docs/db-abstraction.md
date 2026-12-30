# NRF database abstraction

The first phase keeps MongoDB and the existing wire/document formats. Business
code uses `internal/db.NrfDbOperation`; only `internal/db/mongodb` imports MongoDB
packages. `NrfApp` owns the factory-created instance and passes it to Context
helpers. The first-phase Mongo implementation still encapsulates mongoapi's
process-wide client; independent clients and conversion of other CRUD to native
operations belong to phase two.

Development baseline: `daceecf54640580d18074479608b9058ca3fbc94`, on the independent
`feat/nrf-db-abstraction` branch. The earlier implementation from `ddaae41` is
preserved as snapshot commit `0f75e22` on `backup/nrf-db-abstraction-ddaae41`.
The snapshot's test results do not validate this newer baseline.

Local verification on this baseline: `go test -vet=all ./...` passes, including
upstream identity, TLS, FQDN and heartbeat tests. The Mongo contract still requires
`MONGODB_URL`; driver mock command tests do not replace a real MongoDB run.

Existing native heartbeat operations in this baseline remain native and atomic;
they are encapsulated in the Mongo implementation rather than downgraded to
read/modify/write. This is preservation of existing behavior, not phase-two work.

## Configuration

Merge [the DB example](../config/db.example.yaml) into the existing NRF config.
Keep all unrelated SBI, OAuth, certificate, PLMN and logger settings.

`configuration.db` takes precedence. An invalid new block is an error. Only when
it is absent do `MongoDBName` and `MongoDBUrl` supply the legacy configuration,
with a deprecation warning. Legacy fields remain supported for one release.

## Preserved behavior and approved change

- Registration preserves the existed flag, HTTP 201/200, notification behavior
  and the baseline's heartbeat stamp, certificate recovery and suspension handling.
- Deregistration decodes profiles before deletion and checks the deleted count. It uses the original
  profiles used for notification.
- Discovery preserves all 33 currently supported input parameters, their
  presence/multiple values and existing complex-query behavior. Filter errors
  remain 400; database errors remain 500.
- Patch accepts raw JSON so null values, empty JSON pointers and unknown fields
  survive transport. Legacy patch/remove and PUT `$set` semantics are preserved.
  NF profile patch failures remain 400, readback failures 500; subscription
  update failures retain the original 204 response.
- Notification matches remain separate queries with the original order,
  continue-after-error behavior and duplicate results.
- Preserve all four baseline indexes and the sweep's atomic claims, per-timer
  deadlines, suspension ownership and re-registration checks. The new heartbeat
  interface methods expose business parameters only; database predicates remain
  private to MongoDB.
- Shutdown stops services and leaves the registry intact, as in `daceecf`.
  Close runs after all serving/sweep goroutines have stopped, with an uncancelled
  cleanup context. `DeleteAllNfProfiles` is an explicit operation, not a shutdown
  action. This supersedes the old baseline's shutdown Drop rule.
- **Approved behavior change:** creating an existing subscription ID now returns
  `db.ErrAlreadyExists` without changing the original document. The processor
  retains HTTP 500. This uses mongoapi's existing PutOneNotUpdate helper; it does
  not add a unique index or promise concurrent insert isolation.

Existing map-shaped documents are retained in profile and subscription
operations and responses. They remain `db.Document` rather than typed response
models to preserve fields and JSON formats. Driver-specific filters and all
collection constants are private to the Mongo implementation.

## Verification

```sh
go test ./...
go generate ./internal/db
git diff --exit-code -- internal/db/mocks/mock_db.go
golangci-lint run ./...
```

Without `MONGODB_URL`, Mongo integration tests explicitly skip; mock/unit tests
still run. Set it to an isolated MongoDB 7 test instance to run the contract:

```sh
MONGODB_URL=mongodb://127.0.0.1:27017 go test -v ./internal/db/mongodb
```

The test creates a unique `nrf_contract_*` database, runs the public-interface
contract, drops only that database and closes the connection. CI provides MongoDB
7 and checks that generated mocks are reproducible. Full `test.sh` and old/new DB
export comparisons require the existing free5gc integration environment; passing
unit tests or skipped integration tests does not complete that acceptance.

The baseline DB/API comparison should remain identical except for the explicitly
approved duplicate-subscription correction, which needs its own before/after case.
