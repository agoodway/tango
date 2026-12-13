-- Original V04 shares a version marker with the revised schema.
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_constraint
        WHERE convalidated AND contype = 'c' AND (
            (conrelid = '"$SCHEMA$".tango_authorizations'::regclass AND conname IN (
                'tango_authorizations_unconsumed_access_token_check',
                'tango_authorizations_provider_data_check',
                'tango_authorizations_completion_mode_check',
                'tango_authorizations_consume_connection_check')) OR
            (conrelid = '"$SCHEMA$".tango_oauth_sessions'::regclass AND conname IN (
                'tango_oauth_sessions_completion_mode_check',
                'tango_oauth_sessions_consume_connection_check'))
        )) <> 6 THEN
        RAISE EXCEPTION 'Revised Tango V04 required';
    END IF;
END $$;

--SPLIT--

CREATE TABLE "$SCHEMA$".tango_issuances (
    kind text NOT NULL,
    row_id bigint NOT NULL,
    identity_uuid uuid NOT NULL,
    erased_binding bytea,
    PRIMARY KEY (kind, row_id),
    UNIQUE (kind, identity_uuid)
);

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_connections ADD COLUMN grant_uuid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    ADD COLUMN refresh_inherited boolean,
    ADD COLUMN legacy_identity boolean NOT NULL DEFAULT true;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_connections ALTER COLUMN legacy_identity SET DEFAULT false,
    ALTER COLUMN refresh_inherited SET DEFAULT false;

--SPLIT--

INSERT INTO "$SCHEMA$".tango_issuances (kind, row_id, identity_uuid)
SELECT 'grant', id, grant_uuid FROM "$SCHEMA$".tango_connections;

--SPLIT--

CREATE FUNCTION "$SCHEMA$".tango_guard_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO "$SCHEMA$".tango_issuances (kind, row_id, identity_uuid)
        VALUES ('grant', NEW.id, NEW.grant_uuid);
    ELSIF NEW.id <> OLD.id
        OR NEW.provider_id <> OLD.provider_id
        OR NEW.tenant_id <> OLD.tenant_id
        OR NEW.refresh_inherited IS DISTINCT FROM OLD.refresh_inherited
        OR NEW.grant_uuid <> OLD.grant_uuid
        OR NEW.legacy_identity <> OLD.legacy_identity
        OR (OLD.status = 'revoked' AND NEW.status <> 'revoked') THEN
        RAISE EXCEPTION 'Immutable Tango binding';
    END IF;
    RETURN NEW;
END $$;

--SPLIT--

CREATE TRIGGER tango_guard BEFORE INSERT OR UPDATE ON "$SCHEMA$".tango_connections FOR EACH ROW EXECUTE FUNCTION "$SCHEMA$".tango_guard_grant();

--SPLIT--

CREATE INDEX tango_connections_route ON "$SCHEMA$".tango_connections (tenant_id, provider_id, id);

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_oauth_sessions ADD COLUMN attempt_uuid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    ADD COLUMN legacy_identity boolean NOT NULL DEFAULT true,
    ADD COLUMN invalidated_at timestamptz;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_oauth_sessions ALTER COLUMN legacy_identity SET DEFAULT false;

--SPLIT--

INSERT INTO "$SCHEMA$".tango_issuances (kind, row_id, identity_uuid)
SELECT 'attempt', id, attempt_uuid FROM "$SCHEMA$".tango_oauth_sessions;

--SPLIT--

CREATE FUNCTION "$SCHEMA$".tango_guard_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO "$SCHEMA$".tango_issuances (kind, row_id, identity_uuid)
        VALUES ('attempt', NEW.id, NEW.attempt_uuid);
    ELSIF NEW.id <> OLD.id
        OR NEW.provider_id <> OLD.provider_id
        OR NEW.tenant_id <> OLD.tenant_id
        OR NEW.completion_mode <> OLD.completion_mode
        OR NEW.expected_connection_id IS DISTINCT FROM OLD.expected_connection_id
        OR NEW.attempt_uuid <> OLD.attempt_uuid
        OR NEW.legacy_identity <> OLD.legacy_identity
        OR (OLD.invalidated_at IS NOT NULL AND NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at) THEN
        RAISE EXCEPTION 'Immutable Tango binding';
    END IF;
    RETURN NEW;
END $$;

--SPLIT--

CREATE TRIGGER tango_guard BEFORE INSERT OR UPDATE ON "$SCHEMA$".tango_oauth_sessions FOR EACH ROW EXECUTE FUNCTION "$SCHEMA$".tango_guard_attempt();

--SPLIT--

CREATE INDEX tango_oauth_sessions_route ON "$SCHEMA$".tango_oauth_sessions (tenant_id, provider_id, id);

--SPLIT--

INSERT INTO "$SCHEMA$".tango_issuances (kind, row_id, identity_uuid)
SELECT 'candidate', id, gen_random_uuid() FROM "$SCHEMA$".tango_authorizations;

--SPLIT--

CREATE FUNCTION "$SCHEMA$".tango_guard_candidate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO "$SCHEMA$".tango_issuances (kind, row_id, identity_uuid)
        VALUES ('candidate', NEW.id, gen_random_uuid());
    ELSIF NEW.id <> OLD.id
        OR NEW.provider_id <> OLD.provider_id
        OR NEW.tenant_id <> OLD.tenant_id
        OR NEW.completion_mode <> OLD.completion_mode
        OR NEW.expected_connection_id IS DISTINCT FROM OLD.expected_connection_id
        OR NEW.oauth_session_id <> OLD.oauth_session_id THEN
        RAISE EXCEPTION 'Immutable Tango binding';
    END IF;
    RETURN NEW;
END $$;

--SPLIT--

CREATE TRIGGER tango_guard BEFORE INSERT OR UPDATE ON "$SCHEMA$".tango_authorizations FOR EACH ROW EXECUTE FUNCTION "$SCHEMA$".tango_guard_candidate();

--SPLIT--

CREATE INDEX tango_authorizations_route ON "$SCHEMA$".tango_authorizations (tenant_id, provider_id, id);

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_oauth_sessions
    DROP CONSTRAINT tango_oauth_sessions_expected_connection_id_fkey,
    ADD CONSTRAINT tango_oauth_sessions_expected_connection_id_fkey
    FOREIGN KEY (expected_connection_id) REFERENCES "$SCHEMA$".tango_connections(id) ON DELETE RESTRICT;

--SPLIT--

CREATE INDEX tango_oauth_sessions_expected ON "$SCHEMA$".tango_oauth_sessions (expected_connection_id);

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_authorizations
    DROP CONSTRAINT tango_authorizations_expected_connection_id_fkey,
    ADD CONSTRAINT tango_authorizations_expected_connection_id_fkey
    FOREIGN KEY (expected_connection_id) REFERENCES "$SCHEMA$".tango_connections(id) ON DELETE RESTRICT;

--SPLIT--

CREATE INDEX tango_authorizations_expected ON "$SCHEMA$".tango_authorizations (expected_connection_id);

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_authorizations
    DROP CONSTRAINT tango_authorizations_verified_connection_id_fkey,
    ADD CONSTRAINT tango_authorizations_verified_connection_id_fkey
    FOREIGN KEY (verified_connection_id) REFERENCES "$SCHEMA$".tango_connections(id) ON DELETE RESTRICT;

--SPLIT--

CREATE INDEX tango_authorizations_verified ON "$SCHEMA$".tango_authorizations (verified_connection_id);
