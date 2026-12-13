defmodule Tango.Migrations.V05 do
  @moduledoc "Immutable issuance identities and explicit attempt cleanup. See docs/erasure.md."
  use EctoEvolver.Version,
    otp_app: :tango,
    version: "05",
    sql_path: "repo/sql/versions"
end
