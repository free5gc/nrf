package postgresql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/free5gc/nrf/internal/db"
)

func (n *nrfPostgres) PutNfProfile(ctx context.Context, id string, profile db.Document) (bool, error) {
	if profile == nil {
		return false, fmt.Errorf("profile must be an object")
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		return false, err
	}
	var existed bool
	// revision is private metadata: the flag remains correct under concurrent PUTs.
	err = n.pool.QueryRow(ctx, `INSERT INTO nrf_profiles AS p (id, document)
		VALUES ($1, jsonb_build_object('nfInstanceId', $1::text) || $2::jsonb)
		ON CONFLICT (id) DO UPDATE SET document = p.document || $2::jsonb, revision = p.revision + 1
		RETURNING revision > 0`, id, raw).Scan(&existed)
	return existed, err
}

func (n *nrfPostgres) GetNfProfile(ctx context.Context, id string) (db.Document, error) {
	return scanDocument(n.pool.QueryRow(ctx, "SELECT document FROM nrf_profiles WHERE id = $1", id))
}

func (n *nrfPostgres) GetNfProfileByType(ctx context.Context, nfType string) (db.Document, error) {
	return scanDocument(n.pool.QueryRow(ctx,
		"SELECT document FROM nrf_profiles WHERE document->>'nfType' = $1 LIMIT 1", nfType))
}

func (n *nrfPostgres) PatchNfProfile(ctx context.Context, id string, patch json.RawMessage) (db.Document, error) {
	return n.patch(ctx, "nrf_profiles", id, patch)
}

// patch preserves the existing top-level merge after applying JSON Patch. Thus
// removing a top-level field leaves the old stored field, as in the Mongo backend.
func (n *nrfPostgres) patch(ctx context.Context, table, id string, raw json.RawMessage) (db.Document, error) {
	patch, err := jsonpatch.DecodePatch(raw)
	if err != nil {
		return nil, &db.PatchError{Err: err}
	}
	tx, err := n.pool.Begin(ctx)
	if err != nil {
		return nil, &db.PatchError{Err: err}
	}
	defer rollback(ctx, tx)
	// table is always a private constant; client values are bound parameters.
	doc, err := scanDocument(tx.QueryRow(ctx, "SELECT document FROM "+table+" WHERE id = $1 FOR UPDATE", id))
	if err != nil {
		return nil, &db.PatchError{Err: err}
	}
	original, err := json.Marshal(doc)
	if err != nil {
		return nil, &db.PatchError{Err: err}
	}
	updated, err := patch.Apply(original)
	if err != nil {
		return nil, &db.PatchError{Err: err}
	}
	var object db.Document
	if err = json.Unmarshal(updated, &object); err != nil || object == nil {
		return nil, &db.PatchError{Err: fmt.Errorf("patched document must be an object")}
	}
	sql := "UPDATE " + table + " SET document = document || $2::jsonb WHERE id = $1"
	if _, err = tx.Exec(ctx, sql, id, updated); err != nil {
		return nil, &db.PatchError{Err: err}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, &db.PatchError{Err: err}
	}
	return scanDocument(n.pool.QueryRow(ctx, "SELECT document FROM "+table+" WHERE id = $1", id))
}

func (n *nrfPostgres) DeleteNfProfile(ctx context.Context, id string) ([]db.Document, error) {
	docs, err := n.documents(ctx, "DELETE FROM nrf_profiles WHERE id = $1 RETURNING document", id)
	if err == nil && len(docs) == 0 {
		return nil, db.ErrNotFound
	}
	return docs, err
}

func (n *nrfPostgres) DeleteAllNfProfiles(ctx context.Context) error {
	_, err := n.pool.Exec(ctx, "DELETE FROM nrf_profiles")
	return err
}

func (n *nrfPostgres) CreateSubscription(ctx context.Context, sub db.Document) error {
	id, ok := sub["subscriptionId"].(string)
	if !ok || id == "" {
		return fmt.Errorf("subscriptionId is required")
	}
	raw, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	_, err = n.pool.Exec(ctx, "INSERT INTO nrf_subscriptions (id, document) VALUES ($1, $2::jsonb)", id, raw)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return db.ErrAlreadyExists
	}
	return err
}

func (n *nrfPostgres) PatchSubscription(ctx context.Context, id string, patch json.RawMessage) (db.Document, error) {
	return n.patch(ctx, "nrf_subscriptions", id, patch)
}

func (n *nrfPostgres) DeleteSubscription(ctx context.Context, id string) error {
	_, err := n.pool.Exec(ctx, "DELETE FROM nrf_subscriptions WHERE id = $1", id)
	return err
}

func (n *nrfPostgres) GetUriList(ctx context.Context, nfType string) (db.Document, error) {
	return scanDocument(n.pool.QueryRow(ctx, "SELECT document FROM nrf_uri_lists WHERE id = $1", nfType))
}

func (n *nrfPostgres) ListUriLists(ctx context.Context, nfType string) ([]db.Document, error) {
	return n.documents(ctx, "SELECT document FROM nrf_uri_lists WHERE $1::text = '' OR id = $1", nfType)
}

func (n *nrfPostgres) AddUriToList(ctx context.Context, nfType, uri string) error {
	// The row lock taken by ON CONFLICT serializes additions without losing links.
	_, err := n.pool.Exec(ctx, `INSERT INTO nrf_uri_lists AS u (id, document)
		VALUES ($1, jsonb_build_object('nfType', $1::text, '_link',
			jsonb_build_object('item', jsonb_build_array(jsonb_build_object('href', $2::text)))))
		ON CONFLICT (id) DO UPDATE SET document = CASE
			WHEN u.document #> '{_link,item}' @> jsonb_build_array(jsonb_build_object('href', $2::text))
			THEN u.document ELSE jsonb_set(u.document, '{_link,item}',
			(u.document #> '{_link,item}') || jsonb_build_array(jsonb_build_object('href', $2::text))) END`, nfType, uri)
	return err
}

func (n *nrfPostgres) RemoveUriFromList(ctx context.Context, nfType, uri string) error {
	_, err := n.pool.Exec(ctx, `UPDATE nrf_uri_lists SET document = jsonb_set(document, '{_link,item}',
		COALESCE((SELECT jsonb_agg(item ORDER BY ordinal)
		FROM jsonb_array_elements(document #> '{_link,item}') WITH ORDINALITY AS links(item, ordinal)
		WHERE item->>'href' IS DISTINCT FROM $2::text), '[]'::jsonb)) WHERE id = $1`, nfType, uri)
	return err
}
