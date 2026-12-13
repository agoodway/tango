defmodule Tango.ErasureTest do
  use Tango.DatabaseCase, async: false
  alias Ecto.Multi
  alias Tango.{Erasure, Factory}
  alias Tango.Schemas.{Connection, OAuthSession}

  setup do
    p = Factory.create_provider()
    tenant = Factory.tenant_id()
    %{provider: p, tenant: tenant, grant: Factory.create_connection(p, tenant)}
  end

  defp target(kind, id) do
    assert {:ok, [%{id: ^id} = t]} =
             Erasure.inventory(Repo, kind: kind, after_id: id - 1, limit: 1)

    t
  end

  defp execute(action, t) do
    apply(Erasure, action, [Multi.new(), :step, t.tenant_id, t]) |> Repo.transaction()
  end

  test "refresh retains identity, expiry needs retirement and verification requires commit",
       ctx do
    t = target(:grant, ctx.grant.id)

    refreshed =
      ctx.grant
      |> Connection.refresh_changeset(%{"access_token" => "synthetic-rotated"})
      |> Repo.update!()

    assert refreshed.grant_uuid == t.grant_uuid
    expired = refreshed |> change(status: :expired) |> Repo.update!()
    assert {:error, :step, :ineligible, _} = execute(:multi_erase, t)
    assert {:ok, _} = execute(:multi_retire, t)

    assert_raise Postgrex.Error, ~r/Immutable Tango binding/, fn ->
      expired |> change(status: :active) |> Repo.update!(mode: :savepoint)
    end

    assert {:ok, _} =
             Multi.new()
             |> Erasure.multi_lock(:lock, ctx.tenant, t)
             |> Erasure.multi_erase(:erase, ctx.tenant, t)
             |> Multi.run(:host, fn repo, _ ->
               assert {:error, :transaction_open} = Erasure.verify_absent(repo, ctx.tenant, t)
               {:ok, :done}
             end)
             |> Repo.transaction()

    assert :ok = Erasure.verify_absent(Repo, ctx.tenant, t)
  end

  test "corrupt ciphertext, rollback, exact replay and successor isolation", ctx do
    Repo.query!("UPDATE tango_connections SET access_token=$1 WHERE id=$2", [<<1>>, ctx.grant.id])
    t = target(:grant, ctx.grant.id)
    assert t.grant_uuid == ctx.grant.grant_uuid
    refute Map.has_key?(t, :access_token)
    assert {:error, :step, :ineligible, _} = execute(:multi_erase, t)
    assert {:error, :step, :mismatch, _} = execute(:multi_retire, %{t | tenant_id: "other"})
    assert {:ok, %{step: :connection_revoked}} = execute(:multi_retire, t)
    assert {:ok, %{step: :already_retired}} = execute(:multi_retire, t)
    next = Factory.create_connection(ctx.provider, ctx.tenant)
    next = Repo.reload!(next)

    assert {:error, :step, :occupied, _} =
             execute(:multi_erase, %{t | grant_uuid: next.grant_uuid})

    evidence =
      from(i in "tango_issuances",
        where: i.kind == "grant" and i.row_id == ^t.id,
        select: i.erased_binding
      )

    audit =
      from(a in Tango.Schemas.AuditLog,
        where: a.provider_id == ^t.provider_id and a.event_type == :credential_erased
      )

    assert {:error, :host, :veto, _} =
             Multi.new()
             |> Erasure.multi_erase(:erase, ctx.tenant, t)
             |> Multi.run(:host, fn repo, %{erase: %{grants: 1}} ->
               refute repo.exists?(from(c in Connection, where: c.id == ^t.id))
               assert repo.exists?(audit)
               assert repo.one!(evidence)
               {:error, :veto}
             end)
             |> Repo.transaction()

    refute Repo.exists?(audit)
    refute Repo.one!(evidence)
    assert Repo.exists?(from(c in Connection, where: c.id == ^t.id))
    assert {:error, :occupied} = Erasure.verify_absent(Repo, ctx.tenant, t)
    assert {:ok, %{step: %{grants: 1}}} = execute(:multi_erase, t)
    assert :ok = Erasure.verify_absent(Repo, ctx.tenant, t)
    binding = {t.prefix, t.provider_id, t.provider_slug, t.tenant_id, nil}

    assert Repo.one!(evidence) ==
             :crypto.hash(:sha256, :erlang.term_to_binary(binding, minor_version: 2))

    assert {:ok, %{step: :already_absent}} = execute(:multi_erase, t)
    assert {:error, :unproven} = Erasure.verify_absent(Repo, "other", %{t | tenant_id: "other"})
    assert Repo.get!(Connection, next.id) == next
  end

  test "attempt without candidate blocks grant until explicitly erased", ctx do
    s =
      Factory.create_oauth_session(ctx.provider, ctx.tenant, %{
        expected_connection_id: ctx.grant.id
      })

    a = target(:attempt, s.id)
    refute inspect(a) =~ s.session_token
    assert a.expected_connection_id == ctx.grant.id
    t = target(:grant, ctx.grant.id)
    assert {:ok, _} = execute(:multi_retire, t)
    assert {:error, :step, :dependent_attempts, _} = execute(:multi_erase, t)
    assert {:error, :step, :ineligible, _} = execute(:multi_erase, a)
    assert {:ok, _} = execute(:multi_invalidate, a)
    stamp = Repo.get!(OAuthSession, s.id).invalidated_at
    assert stamp
    assert {:ok, %{step: :already_invalidated}} = execute(:multi_invalidate, a)
    assert Repo.get!(OAuthSession, s.id).invalidated_at == stamp
    assert {:ok, %{step: %{sessions: 1, candidates: 0}}} = execute(:multi_erase, a)
    assert :ok = Erasure.verify_absent(Repo, ctx.tenant, a)
    assert {:ok, _} = execute(:multi_erase, t)
  end

  test "lifecycle queries and results exclude session secrets", ctx do
    s = Factory.create_expired_oauth_session(ctx.provider, ctx.tenant)
    handler = make_ref()
    parent = self()

    :telemetry.attach(
      handler,
      [:tango, :test_repo, :query],
      fn _, _, metadata, _ ->
        if self() == parent do
          send(parent, :observed)
          if inspect(metadata, limit: :infinity) =~ s.session_token, do: send(parent, :leaked)
        end
      end,
      nil
    )

    on_exit(fn -> :telemetry.detach(handler) end)
    t = target(:attempt, s.id)
    assert {:ok, result} = execute(:multi_erase, t)
    refute inspect({result, t}) =~ s.session_token
    assert_received :observed
    refute_received :leaked
  end

  test "managed deployment blocks alternate lifecycle writers", ctx do
    Application.put_env(:tango, :managed, true)
    on_exit(fn -> Application.delete_env(:tango, :managed) end)
    assert {:error, :managed_only} = Tango.create_session(ctx.provider.slug, ctx.tenant)
    assert {:error, :managed_only} = Tango.revoke_connection(ctx.grant.id, ctx.tenant)
    assert {:error, :managed_only} = Tango.Connection.revoke_tenant_connections(ctx.tenant)
    assert {:error, :managed_only} = Tango.Provider.delete_provider(ctx.provider)

    for attrs <- [%{active: false}, %{"active" => "false"}] do
      assert {:error, :managed_only} = Tango.update_provider(ctx.provider, attrs)
    end

    assert Repo.reload!(ctx.provider).active

    assert {:error, :managed_only} =
             Tango.Provider.update_provider(ctx.provider, %{slug: "changed"})

    assert {:error, :managed_only} = Tango.cleanup_expired_sessions()
    assert {:error, :managed_only} = Tango.cleanup_expired_authorizations()
    assert {:error, :managed_only} = Tango.Connection.cleanup_expired_connections()
    assert Repo.reload!(ctx.grant).status == :active
  end

  test "issued UUID and numeric ID remain reserved after erasure", ctx do
    t = target(:grant, ctx.grant.id)
    assert {:ok, _} = execute(:multi_retire, t)
    assert {:ok, _} = execute(:multi_erase, t)

    for attrs <- [%{grant_uuid: t.grant_uuid}, %{id: t.id}] do
      assert_raise Ecto.ConstraintError, ~r/tango_issuances/, fn ->
        struct!(
          %Connection{
            provider_id: t.provider_id,
            tenant_id: t.tenant_id,
            access_token: "synthetic"
          },
          attrs
        )
        |> Repo.insert!(mode: :savepoint)
      end
    end

    assert :ok = Erasure.verify_absent(Repo, ctx.tenant, t)
  end

  test "a forged target cannot probe another tenant's numeric IDs", ctx do
    other_tenant = Factory.tenant_id()
    other = Factory.create_connection(ctx.provider, other_tenant)
    Factory.create_oauth_session(ctx.provider, other_tenant, %{expected_connection_id: other.id})
    forged = %{target(:grant, ctx.grant.id) | id: other.id, grant_uuid: Ecto.UUID.generate()}

    assert {:error, :step, :unproven, _} = execute(:multi_erase, forged)
    assert {:error, :step, :mismatch, _} = execute(:multi_lock, forged)
    assert {:error, :unproven} = Erasure.verify_absent(Repo, ctx.tenant, forged)
    assert Repo.reload!(other).status == :active
  end

  test "unexpected disappearance and wrong stores cannot verify", ctx do
    t = target(:grant, ctx.grant.id)
    Repo.delete!(ctx.grant)
    assert {:error, :unproven} = Erasure.verify_absent(Repo, ctx.tenant, t)
    assert {:error, :wrong_store} = Erasure.verify_absent(Tango.Repo, ctx.tenant, t)
    assert {:error, :step, :unproven, _} = execute(:multi_erase, t)
  end
end
