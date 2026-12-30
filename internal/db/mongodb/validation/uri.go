// Package validation isolates MongoDB driver validation from the NRF configuration model.
package validation

import (
	"errors"

	"go.mongodb.org/mongo-driver/mongo/options"
)

// URI deliberately discards driver errors which may contain credentials.
func URI(raw string) error {
	if raw == "" || options.Client().ApplyURI(raw).Validate() != nil {
		return errors.New("invalid db.mongodb.url")
	}
	return nil
}
