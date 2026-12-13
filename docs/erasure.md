# Managed credential retirement and erasure (unreleased V05)

Retirement stops future active grant lookups after commit. Invalidation closes a session to staged claim, candidate insertion, verification, finalization and proof consumption. Neither action deletes credentials. Erasure deletes the entire targeted row set from the live database. It makes no network calls.

## Upgrade with writers stopped

1. Drain direct flows, workers, refreshes, callbacks and old nodes. Check the [revised V04 shape](SETUP.md#checking-an-already-applied-v04). V05 checks six named validated constraints because two schema shapes shared the V04 marker. Review definitions separately. Require PostgreSQL with gen_random_uuid() available.
2. Apply a new host migration before serving this code, including in unmanaged deployments. Use the same prefix throughout. Fresh installs can use the current setup wrapper.

   ```elixir
   defmodule MyApp.Repo.Migrations.UpgradeTangoV05 do
     use Ecto.Migration
     def up, do: Tango.Migration.up(version: 5)
     def down, do: Tango.Migration.down(version: 4)
   end
   ```

3. Rehearse the maintenance window. UUID backfill rewrites tables, builds indexes, validates restrictive foreign keys and registers all surviving rows in one migration transaction. Budget exclusive locks, disk space, WAL and replica lag. Confirm the provider table comment reads `Tango version=5`.
4. Reconcile all inventory pages with host records. A row with `legacy_identity: true` received a UUID during migration. This identifies only the surviving row. It cannot recover overwritten generations, old numeric IDs already deleted before V05, actual issuance dates or proof of token provenance. Quarantine ambiguous history. Grant `refresh_inherited` is nil for backfilled rows, true for new inherited grants and false for new grants without Tango inheritance. Treat both sides of historical continuity as potentially sharing material.
5. Set `config :tango, managed: true` consistently before admitting traffic. Restrict provider administration and database writes. Never mix lifecycle modes or run a competing cleanup job. The configured Ecto Repo, static schema prefix and database lineage must stay fixed. Dynamic Repo overrides are unsupported. Host code owns authorization, lifecycle policy, durable requests and audit retention.

Managed mode rejects direct session creation and exchange, ordinary single and bulk revoke, provider removal, deactivation through updates and slug changes, and bulk session, candidate and connection cleaners. Use staged flows and the operations below. Without this setting existing direct flows and optional refresh inheritance remain available. Unmanaged expired connection cleanup locks eligible routes in generation order and rechecks dependencies. Both direct and staged exchanges recheck their session after the provider responds. All modes now enforce immutable issuance IDs, tenant and provider bindings, completion mode and expected connection bindings. Revoked grants cannot be reopened. Direct SQL, test fixtures, privileged provider deletes and custom credential writers are outside the supported protocol. Restrict these separately.

## Issuance and locking

Supply canonical UUID strings using `attempt_uuid:` on `Tango.create_authorization_session/3` and `grant_uuid:` on `Tango.multi_finalize_authorization/5`, or let Tango generate them. Malformed or reserved UUIDs return `:invalid_identity`. Reconcile a retry against existing host records before issuing another identity. Keep the returned session ID and UUID, and the new connection ID and UUID. ConnectionInfo includes grant_uuid. Refresh retains the grant identity. Each replacement inserts a new row even for the same subject. Managed finalization never copies a predecessor refresh token. With `require_refresh_token: true` a missing candidate refresh token aborts the transaction. Otherwise the successor can have no refresh token. Passing `managed: true` to finalization alone selects this token rule without enabling the deployment guards.

Inside a host transaction, call `Tango.Erasure.lock_generations(Repo, pairs)` once with the union of all affected `{provider_id, tenant_id}` pairs, including hidden providers. Tango sorts distinct pairs by numeric provider ID then binary tenant and namespaces advisory locks by prefix. Rediscover routes and restart on changes. Take session locks before candidate locks, then provider if required, then connection. Use one erase target per transaction. Grant erasure locks the exact connection, then refuses any reference. It never automatically deletes dependent attempts. Staging releases its claim transaction for external exchange and reloads under the generation lock before insertion. Verification also rechecks after external work. Do not wrap network calls in a host transaction.

## Transaction contract

```elixir
alias Tango.Erasure
{:ok, rows} = Erasure.inventory(Repo, kind: :grant, after_id: 0, limit: 500)
# Select the exact row by a trusted host binding. Obtain tenant from authority.
target = Enum.find(rows, &(&1.grant_uuid == recorded_uuid))

Ecto.Multi.new()
|> Erasure.multi_retire(:retired, tenant, target)
|> Repo.transaction()
```

Scan grants and attempts separately using the last returned numeric id as after_id until empty. Repeat scans to catch concurrent commits. Inventory spans all tenants and statuses and contains sensitive routing metadata. Keep it server-side. It excludes token fields, session secrets, subjects, claims, payloads, configuration and provider secrets. Session inserts and secret-bearing session reads suppress SQL logs and Ecto query events. Lifecycle queries disable SQL logging and never load encrypted columns. Protect host telemetry and avoid logging Multi results from surrounding flows.

Pass the inventory map unchanged. Identity requires prefix, tenant_id, provider_id, provider_slug, kind, id and the matching grant_uuid or attempt_uuid. Attempts also require completion_mode and candidate_id, including explicit nil. If staging changed the candidate set, rediscover under lock before recording cancellation. Freeze the binding at invalidation. Repeated retirement and invalidation preserve the original transition. Record deadlines and evidence in the same host Multi.

For each session referencing a grant via expected_connection_id, candidate_expected_id or verified_connection_id, process a separate attempt request first. Include pending sessions without candidates and completed proofs. Use `multi_invalidate/4` before erasing unexpired sessions, even when their candidate was consumed or expired. Deleting a candidate and its session leaves proof effects and connections intact. A grant must be revoked. Active and expired grants require explicit retirement.

```elixir
Ecto.Multi.new()
|> Erasure.multi_lock(:locked, tenant, target)
# Insert the host claim and lease check here.
|> Erasure.multi_erase(:deleted, tenant, target)
# Record host evidence and recheck the lease here.
|> Repo.transaction()
```

The optional lock step requires a live target. Erase can also run alone. Every failed step rolls back earlier writes. A successful deletion returns the id and grant, session and candidate counts, writes a bounded audit event and seals the target binding in tango_issuances. The registry permanently reserves per-kind numeric IDs and UUIDs, even after deletion. It retains a digest of routing metadata for replay, never a credential fingerprint. Account for registry growth and protect it as identifying metadata. Prior audit rows survive with connection FK set to NULL.

After commit call `Erasure.verify_absent(Repo, tenant, target)` outside any transaction. It requires matching registry evidence and independently checks UUID, numeric ID and references without filtering on status. A surviving occupant, missing evidence or conflicting binding fails. A matching repeated erase returns `:already_absent` without another delete or audit. Never count that as a fresh deletion. After an ambiguous commit, verify before retrying. Check any successor separately against its own host binding.

## Limits and rollback

This establishes fresh reads on one configured database. The registry is local evidence, not a signed receipt or an independent restore journal. Hosts must fence stale snapshots, verify replay and absence on serving or promotable copies, reconcile restores against external history and manage backup expiry. DELETE leaves possible remnants in old snapshots, pages, indexes, WAL, archives and backups. It cannot recall tokens already handed out, zero memory, withdraw provider consent or prove a provider issued distinct token values.

Down migration refuses any issuance history, including erased rows. Only an empty installation can return to V04. Close admission, drain incompatible writers, preserve V05 and keep compatible retirement and verification workers running. Roll forward after correcting failures. Never restore deleted credentials to undo a deployment.
