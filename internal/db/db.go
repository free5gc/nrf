package db

import "errors"

// Document is a schemaless record with the MongoDB _id removed.
type Document = map[string]interface{}

var (
	ErrNotFound      = errors.New("db: not found")
	ErrAlreadyExists = errors.New("db: already exists")
)

type DbType string

const DbTypeMongoDB DbType = "mongodb"
