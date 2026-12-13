defmodule Tango.Erasure do
  @moduledoc """
  Server-side V05 lifecycle operations. Use inventory rows as targets and
  supply the authenticated tenant independently. See docs/erasure.md.
  """
  import Ecto.Query
  alias Ecto.Multi
  alias Tango.Schemas.{AuditLog, Authorization, Connection, OAuthSession, Provider}

  @prefix Connection.__schema__(:prefix) || "public"
  @opts [prefix: @prefix, log: false, telemetry_event: nil]
  @doc "Whether unmanaged lifecycle writers are disabled."
  def managed?, do: Application.get_env(:tango, :managed, false)

  @doc "Return a canonical caller UUID or generate a new issuance UUID."
  def identity(opts, key) when is_list(opts) do
    case Keyword.fetch(opts, key) do
      :error ->
        {:ok, Ecto.UUID.generate()}

      {:ok, value} ->
        case Ecto.UUID.cast(value) do
          {:ok, ^value} -> {:ok, value}
          _ -> {:error, :invalid_identity}
        end
    end
  rescue
    FunctionClauseError -> {:error, :invalid_oauth_options}
  end

  def identity(_opts, _key), do: {:error, :invalid_oauth_options}

  @doc "Bind an issuance UUID and map registry conflicts to a changeset error."
  def assign(changeset, key, uuid) do
    changeset
    |> Ecto.Changeset.put_change(key, uuid)
    |> Ecto.Changeset.unique_constraint(key, name: :tango_issuances_kind_identity_uuid_key)
  end

  @doc "Return a bounded identity conflict without exposing a credential changeset."
  def issuance_error(%Ecto.Changeset{errors: errors}, fallback) do
    if Keyword.has_key?(errors, :attempt_uuid) or Keyword.has_key?(errors, :grant_uuid),
      do: {:error, :invalid_identity},
      else: {:error, fallback}
  end

  defp configured(repo) do
    if repo == Application.get_env(:tango, :repo) and is_atom(repo) and not is_nil(repo) and
         repo.get_dynamic_repo() == repo and
         (Application.get_env(:tango, :schema_prefix) || "public") == @prefix,
       do: :ok,
       else: {:error, :wrong_store}
  end

  @doc "Lock the complete list of {provider_id, tenant_id} routes in one transaction."
  def lock_generations(repo, pairs) do
    with :ok <- configured(repo),
         true <- repo.in_transaction?() and is_list(pairs) and Enum.all?(pairs, &route?/1) do
      Tango.ConnectionLock.lock_ordered(repo, pairs)
    else
      false -> {:error, :invalid_lock}
      error -> error
    end
  end

  # Rows written through Tango.Connection may predate tenant format validation,
  # so accept any non-empty tenant that cannot collide in the lock namespace.
  defp route?({id, tenant}),
    do:
      positive?(id) and is_binary(tenant) and tenant != "" and not String.contains?(tenant, <<0>>)

  defp route?(_), do: false
  defp positive?(id), do: is_integer(id) and id > 0 and id <= 9_223_372_036_854_775_807

  @doc "Read one keyset page. Specify kind: :grant or :attempt, optional after_id and limit (1..500)."
  def inventory(repo, opts) do
    if Keyword.keyword?(opts), do: inventory_page(repo, opts), else: {:error, :invalid_page}
  end

  defp inventory_page(repo, opts) do
    guarded(fn ->
      cursor = Keyword.get(opts, :after_id, 0)
      limit = Keyword.get(opts, :limit, 500)

      with :ok <- configured(repo),
           true <-
             opts[:kind] in [:grant, :attempt] and (cursor == 0 or positive?(cursor)) and
               limit in 1..500 do
        query = from(r in page(opts[:kind]), where: r.id > ^cursor, order_by: r.id, limit: ^limit)
        {:ok, repo.all(query, @opts)}
      else
        false -> {:error, :invalid_page}
        error -> error
      end
    end)
  end

  defp page(:grant) do
    from(c in Connection,
      join: p in Provider,
      on: p.id == c.provider_id,
      select: %{
        prefix: @prefix,
        kind: :grant,
        id: c.id,
        grant_uuid: c.grant_uuid,
        refresh_inherited: c.refresh_inherited,
        legacy_identity: c.legacy_identity,
        tenant_id: c.tenant_id,
        provider_id: c.provider_id,
        provider_slug: p.slug,
        status: c.status,
        expires_at: c.expires_at
      }
    )
  end

  defp page(:attempt) do
    from(s in OAuthSession,
      join: p in Provider,
      on: p.id == s.provider_id,
      left_join: a in Authorization,
      on: a.oauth_session_id == s.id,
      select: %{
        prefix: @prefix,
        kind: :attempt,
        id: s.id,
        attempt_uuid: s.attempt_uuid,
        legacy_identity: s.legacy_identity,
        tenant_id: s.tenant_id,
        provider_id: s.provider_id,
        provider_slug: p.slug,
        completion_mode: s.completion_mode,
        expected_connection_id: s.expected_connection_id,
        invalidated_at: s.invalidated_at,
        expires_at: s.expires_at,
        candidate_id: a.id,
        candidate_expected_id: a.expected_connection_id,
        verified_connection_id: a.verified_connection_id,
        candidate_expires_at: a.expires_at,
        consumed_at: a.consumed_at
      }
    )
  end

  @doc "Revoke an exact active or expired grant. A repeated retirement is a no-op."
  def multi_retire(multi, name, tenant, target), do: step(multi, name, tenant, target, :retire)
  @doc "Permanently close an exact attempt, including one without a candidate."
  def multi_invalidate(multi, name, tenant, target),
    do: step(multi, name, tenant, target, :invalidate)

  @doc "Delete a revoked grant or a closed or expired attempt."
  def multi_erase(multi, name, tenant, target), do: step(multi, name, tenant, target, :erase)
  @doc "Prelock the exact target before a host Multi fence step."
  def multi_lock(multi, name, tenant, target), do: step(multi, name, tenant, target, :lock)

  defp step(multi, name, tenant, target, action) do
    Multi.run(multi, name, fn repo, _ ->
      guarded(fn -> perform(repo, tenant, target, action) end)
    end)
  end

  defp perform(repo, tenant, target, action) do
    with :ok <- validate(repo, tenant, target),
         :ok <- lock_generations(repo, [{target.provider_id, tenant}]),
         {:ok, row} <- locked(repo, target, action) do
      apply_action(repo, target, row, action)
    end
  end

  defp validate(
         repo,
         tenant,
         %{prefix: @prefix, tenant_id: tenant, provider_id: pid, provider_slug: slug, id: id} = t
       ) do
    with :ok <- configured(repo),
         true <- route?({pid, tenant}) and positive?(id) and is_binary(slug) and valid_binding?(t),
         true <- repo.exists?(from(p in Provider, where: p.id == ^pid and p.slug == ^slug), @opts) do
      :ok
    else
      false -> {:error, :mismatch}
      error -> error
    end
  end

  defp validate(_, _, _), do: {:error, :mismatch}

  defp valid_binding?(%{kind: :grant, grant_uuid: u}), do: uuid?(u)

  defp valid_binding?(%{kind: :attempt, attempt_uuid: u, completion_mode: m, candidate_id: c}),
    do: uuid?(u) and m in [:consume, :connection] and (is_nil(c) or positive?(c))

  defp valid_binding?(_), do: false
  defp uuid?(u), do: is_binary(u) and Ecto.UUID.cast(u) == {:ok, u}

  defp exact(%{kind: :grant} = t) do
    from(c in Connection,
      where:
        c.id == ^t.id and c.grant_uuid == ^t.grant_uuid and c.provider_id == ^t.provider_id and
          c.tenant_id == ^t.tenant_id
    )
  end

  defp exact(t) do
    from(s in OAuthSession,
      where:
        s.id == ^t.id and s.attempt_uuid == ^t.attempt_uuid and s.provider_id == ^t.provider_id and
          s.tenant_id == ^t.tenant_id and s.completion_mode == ^t.completion_mode
    )
  end

  # Lock the tenant-scoped row before probing references, so a forged target
  # cannot learn whether another tenant's numeric ID has pending attempts.
  defp locked(repo, %{kind: :grant} = t, action) do
    case repo.one(from(c in exact(t), select: c.status, lock: "FOR UPDATE"), @opts) do
      nil ->
        missing(repo, t, action)

      status ->
        if action in [:lock, :erase] and dependencies?(repo, t.id),
          do: {:error, :dependent_attempts},
          else: {:ok, status}
    end
  end

  defp locked(repo, t, action) do
    query =
      from(s in exact(t),
        select: %{
          closed: not is_nil(s.invalidated_at),
          expired: s.expires_at <= fragment("clock_timestamp()"),
          expected: s.expected_connection_id
        },
        lock: "FOR UPDATE"
      )

    case repo.one(query, @opts) do
      nil -> missing(repo, t, action)
      row -> check_candidate(repo, t, row)
    end
  end

  defp check_candidate(repo, t, row) do
    query =
      from(a in Authorization,
        where: a.oauth_session_id == ^t.id,
        select:
          map(a, [
            :id,
            :provider_id,
            :tenant_id,
            :completion_mode,
            :expected_connection_id,
            :verified_connection_id
          ]),
        lock: "FOR UPDATE"
      )

    candidate = repo.one(query, @opts)

    if matches?(candidate, t, row.expected) and local_reference?(repo, t, row.expected),
      do: {:ok, row},
      else: {:error, :mismatch}
  end

  defp matches?(nil, t, _), do: is_nil(t.candidate_id)

  defp matches?(a, t, expected),
    do:
      a.id == t.candidate_id and a.provider_id == t.provider_id and a.tenant_id == t.tenant_id and
        a.completion_mode == t.completion_mode and a.expected_connection_id == expected and
        a.verified_connection_id in [nil, expected]

  defp local_reference?(_, _, nil), do: true

  defp local_reference?(repo, t, id),
    do:
      repo.exists?(
        from(c in Connection,
          where: c.id == ^id and c.provider_id == ^t.provider_id and c.tenant_id == ^t.tenant_id
        ),
        @opts
      )

  defp missing(repo, t, :erase) do
    with :ok <- absent(repo, t), do: {:ok, :already_absent}
  end

  defp missing(_, _, _), do: {:error, :mismatch}

  defp dependencies?(repo, id), do: any?(repo, nil, dependency_queries(id))

  defp dependency_queries(id) do
    [
      from(s in OAuthSession, where: s.expected_connection_id == ^id),
      from(a in Authorization,
        where: a.expected_connection_id == ^id or a.verified_connection_id == ^id
      )
    ]
  end

  defp apply_action(_, _, _, :lock), do: {:ok, :locked}
  defp apply_action(_, _, :already_absent, :erase), do: {:ok, :already_absent}
  defp apply_action(_, _, :revoked, :retire), do: {:ok, :already_retired}
  defp apply_action(_, _, %{closed: true}, :invalidate), do: {:ok, :already_invalidated}

  defp apply_action(repo, t, status, :retire) when status in [:active, :expired] do
    query = from(c in exact(t), where: c.status == ^status)

    expect_one(
      repo.update_all(
        query,
        [
          set: [status: :revoked, updated_at: DateTime.utc_now() |> DateTime.truncate(:second)],
          inc: [lock_version: 1]
        ],
        @opts
      )
    )

    audit(repo, t, :connection_revoked)
  end

  defp apply_action(repo, t, %{closed: false}, :invalidate) do
    query = from(s in exact(t), update: [set: [invalidated_at: fragment("clock_timestamp()")]])
    expect_one(repo.update_all(query, [], @opts))
    audit(repo, t, :attempt_invalidated)
  end

  defp apply_action(repo, t, :revoked, :erase) do
    delete(repo, from(c in exact(t), where: c.status == :revoked), t.id)
    finish(repo, t)
  end

  defp apply_action(repo, t, %{closed: closed, expired: expired}, :erase)
       when closed or expired do
    if t.candidate_id do
      delete(
        repo,
        from(a in Authorization, where: a.id == ^t.candidate_id and a.oauth_session_id == ^t.id),
        t.candidate_id
      )
    end

    delete(repo, exact(t), t.id)
    finish(repo, t)
  end

  defp apply_action(_, _, _, _), do: {:error, :ineligible}

  defp delete(repo, query, id) do
    {1, [^id]} = repo.delete_all(from(r in query, select: r.id), @opts)
  end

  defp expect_one({1, nil}), do: :ok

  defp finish(repo, t) do
    expect_one(repo.update_all(issuance(t), [set: [erased_binding: digest(t)]], @opts))

    with :ok <- absent(repo, t), {:ok, _} <- audit(repo, t, :credential_erased) do
      {:ok,
       %{
         id: t.id,
         grants: row_count(t.kind == :grant),
         sessions: row_count(t.kind == :attempt),
         candidates: row_count(t.kind == :attempt and not is_nil(t.candidate_id))
       }}
    end
  end

  defp row_count(true), do: 1
  defp row_count(false), do: 0

  defp audit(repo, t, event) do
    entry = %AuditLog{
      event_type: event,
      provider_id: t.provider_id,
      tenant_id: t.tenant_id,
      success: true,
      occurred_at: DateTime.utc_now() |> DateTime.truncate(:second),
      event_data: %{"kind" => Atom.to_string(t.kind), "id" => t.id}
    }

    {:ok, _} = repo.insert(entry, @opts)
    {:ok, event}
  end

  defp issuance(t) do
    kind = Atom.to_string(t.kind)
    uuid = Ecto.UUID.dump!(if t.kind == :grant, do: t.grant_uuid, else: t.attempt_uuid)

    from(i in "tango_issuances",
      where: i.kind == ^kind and i.row_id == ^t.id and i.identity_uuid == ^uuid
    )
  end

  defp digest(t) do
    attempt = if t.kind == :attempt, do: {t.completion_mode, t.candidate_id}

    :crypto.hash(
      :sha256,
      :erlang.term_to_binary({@prefix, t.provider_id, t.provider_slug, t.tenant_id, attempt},
        minor_version: 2
      )
    )
  end

  @doc "Check committed deletion evidence and live absence on the configured store. Call after commit."
  def verify_absent(repo, tenant, t) do
    guarded(fn ->
      with :ok <- validate(repo, tenant, t), false <- repo.in_transaction?() do
        absent(repo, t)
      else
        true -> {:error, :transaction_open}
        error -> error
      end
    end)
  end

  # The binding digest covers the tenant. Until it matches, probe occupancy only
  # within the caller's tenant so a forged target learns nothing about others.
  defp absent(repo, t) do
    binding = repo.one(from(i in issuance(t), select: i.erased_binding), @opts)
    proven = binding == digest(t)

    cond do
      occupied?(repo, t, if(proven, do: nil, else: t.tenant_id)) -> {:error, :occupied}
      not proven -> {:error, :unproven}
      true -> :ok
    end
  end

  defp occupied?(repo, %{kind: :grant} = t, tenant) do
    any?(repo, tenant, [
      from(c in Connection, where: c.grant_uuid == ^t.grant_uuid),
      from(c in Connection, where: c.id == ^t.id)
      | dependency_queries(t.id)
    ])
  end

  defp occupied?(repo, t, tenant) do
    candidate =
      if t.candidate_id, do: [from(a in Authorization, where: a.id == ^t.candidate_id)], else: []

    any?(repo, tenant, [
      from(s in OAuthSession, where: s.attempt_uuid == ^t.attempt_uuid),
      from(s in OAuthSession, where: s.id == ^t.id),
      from(a in Authorization, where: a.oauth_session_id == ^t.id)
      | candidate
    ])
  end

  defp any?(repo, tenant, queries),
    do: Enum.any?(queries, &repo.exists?(scope(&1, tenant), @opts))

  defp scope(query, nil), do: query
  defp scope(query, tenant), do: where(query, [r], r.tenant_id == ^tenant)

  defp guarded(fun) do
    fun.()
  rescue
    _ -> {:error, :storage_failure}
  end
end
