CREATE TABLE IF NOT EXISTS nrf_profiles (
    id text PRIMARY KEY,
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    revision bigint NOT NULL DEFAULT 0
);
-- Also migrate installations created before insertion order was recorded.
ALTER TABLE nrf_profiles ADD COLUMN IF NOT EXISTS seq bigint GENERATED ALWAYS AS IDENTITY;
CREATE TABLE IF NOT EXISTS nrf_subscriptions (
    id text PRIMARY KEY,
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object')
);
CREATE INDEX IF NOT EXISTS nrf_profiles_type ON nrf_profiles ((document->>'nfType'));
CREATE INDEX IF NOT EXISTS nrf_profiles_heartbeat ON nrf_profiles
    ((document->>'nfStatus'), (document->'heartBeatTimer'), (document->>'lastHeartBeat'));
CREATE INDEX IF NOT EXISTS nrf_profiles_suspension ON nrf_profiles
    ((document->>'nfStatus'), (document->>'suspendedAt'), (document->>'lastHeartBeat'));
