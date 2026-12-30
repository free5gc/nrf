package db

import "errors"

// Document is a schemaless record without backend-specific metadata.
type Document = map[string]interface{}

var (
	ErrNotFound      = errors.New("db: not found")
	ErrAlreadyExists = errors.New("db: already exists")
)

type DbType string

const (
	DbTypeMongoDB    DbType = "mongodb"
	DbTypePostgreSQL DbType = "postgresql"
)
