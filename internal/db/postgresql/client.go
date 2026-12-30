// Package postgresql implements NRF persistence using PostgreSQL JSONB documents.
package postgresql

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/nrf/pkg/factory"
)

//go:embed schema.sql
var schema string

type nrfPostgres struct{ pool *pgxpool.Pool }

var _ db.NrfDbOperation = (*nrfPostgres)(nil)

// NewNrf opens an independent pool and initializes tables in the URL's search_path.
// The database must already exist. Initialization is transactional and repeatable.
func NewNrf(ctx context.Context, cfg *factory.PostgresqlConfig) (db.NrfDbOperation, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pool, err := pgxpool.New(ctx, cfg.Url)
	if err != nil {
		return nil, fmt.Errorf("configure postgresql: %w", err)
	}
	n := &nrfPostgres{pool: pool}
	if err = n.initialize(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("initialize postgresql: %w", err)
	}
	return n, nil
}

func (n *nrfPostgres) initialize(ctx context.Context) error {
	tx, err := n.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(ctx, tx)
	// Serialize concurrent startup DDL in the same schema, including index creation.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext(current_schema()), 1314014790)"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, schema); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func rollback(ctx context.Context, tx pgx.Tx) {
	if err := tx.Rollback(context.WithoutCancel(ctx)); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		logger.InitLog.Warnf("Rollback PostgreSQL transaction: %v", err)
	}
}

func (n *nrfPostgres) Close(ctx context.Context) error { n.pool.Close(); return nil }

func scanDocument(row pgx.Row) (db.Document, error) {
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, db.ErrNotFound
		}
		return nil, err
	}
	var doc db.Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	delete(doc, "_id")
	return doc, nil
}

func (n *nrfPostgres) documents(ctx context.Context, sql string, args ...interface{}) ([]db.Document, error) {
	rows, err := n.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]db.Document, 0)
	for rows.Next() {
		doc, scanErr := scanDocument(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, doc)
	}
	return result, rows.Err()
}
