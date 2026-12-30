package dbfactory

import (
	"context"
	"fmt"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/db/mongodb"
	"github.com/free5gc/nrf/internal/db/postgresql"
	"github.com/free5gc/nrf/pkg/factory"
)

func NewNrfDb(ctx context.Context, cfg *factory.DbConfig) (db.NrfDbOperation, error) {
	if cfg == nil {
		return nil, fmt.Errorf("db configuration is required")
	}
	switch db.DbType(cfg.Type) {
	case db.DbTypeMongoDB:
		return mongodb.NewNrf(ctx, cfg.Mongodb)
	case db.DbTypePostgreSQL:
		return postgresql.NewNrf(ctx, cfg.Postgresql)
	default:
		return nil, fmt.Errorf("unsupported db type %q", cfg.Type)
	}
}
