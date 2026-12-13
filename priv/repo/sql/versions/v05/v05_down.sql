LOCK TABLE "$SCHEMA$".tango_connections, "$SCHEMA$".tango_oauth_sessions, "$SCHEMA$".tango_authorizations IN ACCESS EXCLUSIVE MODE;

--SPLIT--

DO $$
BEGIN
    IF EXISTS (SELECT FROM "$SCHEMA$".tango_issuances) THEN
        RAISE EXCEPTION 'Cannot discard Tango issuance history';
    END IF;
END $$;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_connections DROP COLUMN grant_uuid, DROP COLUMN refresh_inherited, DROP COLUMN legacy_identity;

--SPLIT--

DROP TRIGGER tango_guard ON "$SCHEMA$".tango_connections;

--SPLIT--

DROP FUNCTION "$SCHEMA$".tango_guard_grant();

--SPLIT--

DROP INDEX "$SCHEMA$".tango_connections_route;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_oauth_sessions DROP COLUMN attempt_uuid, DROP COLUMN legacy_identity, DROP COLUMN invalidated_at;

--SPLIT--

DROP TRIGGER tango_guard ON "$SCHEMA$".tango_oauth_sessions;

--SPLIT--

DROP FUNCTION "$SCHEMA$".tango_guard_attempt();

--SPLIT--

DROP INDEX "$SCHEMA$".tango_oauth_sessions_route;

--SPLIT--

DROP TRIGGER tango_guard ON "$SCHEMA$".tango_authorizations;

--SPLIT--

DROP FUNCTION "$SCHEMA$".tango_guard_candidate();

--SPLIT--

DROP INDEX "$SCHEMA$".tango_authorizations_route;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_oauth_sessions
    DROP CONSTRAINT tango_oauth_sessions_expected_connection_id_fkey,
    ADD CONSTRAINT tango_oauth_sessions_expected_connection_id_fkey
    FOREIGN KEY (expected_connection_id) REFERENCES "$SCHEMA$".tango_connections(id) ON DELETE SET NULL;

--SPLIT--

DROP INDEX "$SCHEMA$".tango_oauth_sessions_expected;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_authorizations
    DROP CONSTRAINT tango_authorizations_expected_connection_id_fkey,
    ADD CONSTRAINT tango_authorizations_expected_connection_id_fkey
    FOREIGN KEY (expected_connection_id) REFERENCES "$SCHEMA$".tango_connections(id) ON DELETE CASCADE;

--SPLIT--

DROP INDEX "$SCHEMA$".tango_authorizations_expected;

--SPLIT--

ALTER TABLE "$SCHEMA$".tango_authorizations
    DROP CONSTRAINT tango_authorizations_verified_connection_id_fkey,
    ADD CONSTRAINT tango_authorizations_verified_connection_id_fkey
    FOREIGN KEY (verified_connection_id) REFERENCES "$SCHEMA$".tango_connections(id) ON DELETE CASCADE;

--SPLIT--

DROP INDEX "$SCHEMA$".tango_authorizations_verified;

--SPLIT--

DROP TABLE "$SCHEMA$".tango_issuances;
