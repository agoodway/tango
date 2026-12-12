defmodule Tango.Vault.DecryptionError do
  @moduledoc """
  Raised by `Tango.Vault.decrypt!/1` when ciphertext is malformed or fails
  authentication. The message never includes the ciphertext.
  """

  defexception message: "ciphertext could not be decrypted"
end
