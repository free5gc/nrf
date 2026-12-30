package postgresql

import (
	"context"
	"time"

	"github.com/free5gc/nrf/internal/db"
)

func (n *nrfPostgres) BackfillNfHeartbeats(ctx context.Context, at time.Time) error {
	_, err := n.pool.Exec(ctx, `UPDATE nrf_profiles
		SET document = document || jsonb_build_object('lastHeartBeat', $1::text)
		WHERE document->>'nfStatus' IN ('REGISTERED', 'UNDISCOVERABLE') AND NOT document ? 'lastHeartBeat'`,
		at.Format(time.RFC3339))
	return err
}

func (n *nrfPostgres) ListNfHeartbeatTimers(ctx context.Context) ([]interface{}, error) {
	rows, err := n.pool.Query(ctx, `SELECT DISTINCT timer FROM nrf_profiles
		CROSS JOIN LATERAL jsonb_array_elements(CASE
			WHEN jsonb_typeof(document->'heartBeatTimer') = 'array' THEN document->'heartBeatTimer'
			ELSE jsonb_build_array(document->'heartBeatTimer') END) AS timers(timer)
		WHERE document->>'nfStatus' IN ('REGISTERED', 'UNDISCOVERABLE') AND document ? 'heartBeatTimer'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	timers := make([]interface{}, 0)
	for rows.Next() {
		var value interface{}
		if err = rows.Scan(&value); err != nil {
			return nil, err
		}
		timers = append(timers, value)
	}
	return timers, rows.Err()
}

func (n *nrfPostgres) ClaimStaleNfProfile(ctx context.Context, q db.NfSuspensionQuery) (db.Document, error) {
	return scanDocument(n.pool.QueryRow(ctx, `WITH candidate AS (
		SELECT id FROM nrf_profiles WHERE document->>'nfStatus' = $1
		AND (jsonb_path_exists(document, 'lax $.heartBeatTimer ? (@ == $timer)',
			jsonb_build_object('timer', $2::float8)) OR
			($3 AND NOT jsonb_path_exists(document, 'lax $.heartBeatTimer ? (@ > 0)')))
		AND jsonb_typeof(document->'lastHeartBeat') = 'string' AND document->>'lastHeartBeat' < $4
		LIMIT 1 FOR UPDATE SKIP LOCKED)
		UPDATE nrf_profiles AS p SET document = p.document ||
		jsonb_build_object('nfStatus', 'SUSPENDED', 'suspendedAt', $5::text, 'suspendedFrom', $1::text)
		FROM candidate WHERE p.id = candidate.id RETURNING p.document`,
		q.From, q.Timer, q.IncludeUnusableTimer, q.Before.Format(time.RFC3339), q.At.Format(time.RFC3339)))
}

func (n *nrfPostgres) IsNfProfileSuspended(ctx context.Context, id string) (bool, error) {
	var exists bool
	err := n.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nrf_profiles
		WHERE id = $1 AND document->>'nfStatus' = 'SUSPENDED')`, id).Scan(&exists)
	return exists, err
}

func (n *nrfPostgres) BackfillNfSuspensions(ctx context.Context, at time.Time) error {
	_, err := n.pool.Exec(ctx, `UPDATE nrf_profiles
		SET document = document || jsonb_build_object('suspendedAt', $1::text)
		WHERE document->>'nfStatus' = 'SUSPENDED' AND NOT document ? 'suspendedAt'`, at.Format(time.RFC3339))
	return err
}

func (n *nrfPostgres) ClaimStaleSuspendedNfProfile(ctx context.Context, before time.Time) (db.Document, error) {
	return scanDocument(n.pool.QueryRow(ctx, `WITH candidate AS (
		SELECT id FROM nrf_profiles WHERE document->>'nfStatus' = 'SUSPENDED'
		AND jsonb_typeof(document->'suspendedAt') = 'string' AND document->>'suspendedAt' < $1
		AND ((jsonb_typeof(document->'lastHeartBeat') = 'string' AND document->>'lastHeartBeat' < $1)
			OR NOT document ? 'lastHeartBeat')
		LIMIT 1 FOR UPDATE SKIP LOCKED)
		DELETE FROM nrf_profiles AS p USING candidate WHERE p.id = candidate.id RETURNING p.document`,
		before.Format(time.RFC3339)))
}

func (n *nrfPostgres) NfProfileExists(ctx context.Context, id string) (bool, error) {
	var exists bool
	err := n.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nrf_profiles WHERE id = $1)", id).Scan(&exists)
	return exists, err
}

func (n *nrfPostgres) RecordNfHeartbeat(ctx context.Context, id string, timer int, at time.Time) error {
	_, err := n.pool.Exec(ctx, `UPDATE nrf_profiles SET document = document ||
		jsonb_build_object('lastHeartBeat', $2::text, 'heartBeatTimer', $3::int) WHERE id = $1`,
		id, at.Format(time.RFC3339), timer)
	return err
}

func (n *nrfPostgres) ClearNfSuspension(ctx context.Context, id string) (bool, error) {
	result, err := n.pool.Exec(ctx, `UPDATE nrf_profiles
		SET document = document - 'suspendedAt' - 'suspendedFrom'
		WHERE id = $1 AND document->>'nfStatus' IS DISTINCT FROM 'SUSPENDED'
		AND (document ? 'suspendedAt' OR document ? 'suspendedFrom')`, id)
	return result.RowsAffected() > 0, err
}

func (n *nrfPostgres) AdoptNfSuspension(ctx context.Context, id string) error {
	_, err := n.pool.Exec(ctx, `UPDATE nrf_profiles SET document = document - 'suspendedFrom'
		WHERE id = $1 AND document->>'nfStatus' = 'SUSPENDED'`, id)
	return err
}

func (n *nrfPostgres) LiftNfSuspension(ctx context.Context, id, from string) (bool, error) {
	result, err := n.pool.Exec(ctx, `UPDATE nrf_profiles SET document =
		(document - 'suspendedAt' - 'suspendedFrom') || jsonb_build_object('nfStatus', $2::text)
		WHERE id = $1 AND document->>'nfStatus' = 'SUSPENDED' AND document->>'suspendedFrom' = $2`, id, from)
	return result.RowsAffected() > 0, err
}
