defmodule Demo.Repo.Migrations.UpgradeTangoV05 do
  use Ecto.Migration

  def up, do: Tango.Migration.up(version: 5)
  def down, do: Tango.Migration.down(version: 4)
end
