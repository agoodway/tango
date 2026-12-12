defmodule Tango.Vault do
  @moduledoc """
  Encryption vault for OAuth token storage.
  """

  use Cloak.Vault, otp_app: :tango

  @iv_length 12
  @gcm_tag_length 16

  @impl GenServer
  def init(config) do
    config =
      Keyword.put(config, :ciphers,
        default: {
          Cloak.Ciphers.AES.GCM,
          tag: "AES.GCM.V1", key: get_encryption_key(), iv_length: @iv_length
        }
      )

    {:ok, config}
  end

  @doc """
  Encrypts data using the default cipher.

  ## Examples

      encrypted = Tango.Vault.encrypt("sensitive_token")
      {:ok, decrypted} = Tango.Vault.decrypt(encrypted)
  """
  def encrypt(plaintext), do: encrypt!(plaintext)

  @doc """
  Decrypts data using the appropriate cipher.

  Returns `{:ok, plaintext}`, or `{:error, :decryption_failed}` when the
  ciphertext is malformed, has no matching cipher, or fails AES-GCM
  authentication (tampered data or wrong key). The reason never carries the
  ciphertext.

  Operational failures such as `Cloak.VaultNotStarted` are raised, so a
  missing vault is never mistaken for bad data.
  """
  @spec decrypt(term()) :: {:ok, binary()} | {:error, :decryption_failed}
  def decrypt(ciphertext)
      when is_binary(ciphertext) and byte_size(ciphertext) > @iv_length + @gcm_tag_length do
    ciphertext
    |> super()
    |> normalize_decrypt_result()
  end

  # Too short to hold an IV and GCM tag (Cloak's tag decoder would raise).
  def decrypt(_ciphertext), do: {:error, :decryption_failed}

  @doc """
  Decrypts data, raising `Tango.Vault.DecryptionError` when `decrypt/1`
  returns `{:error, :decryption_failed}`.
  """
  @spec decrypt!(term()) :: binary()
  def decrypt!(ciphertext) do
    case decrypt(ciphertext) do
      {:ok, plaintext} -> plaintext
      {:error, :decryption_failed} -> raise Tango.Vault.DecryptionError
    end
  end

  # Cloak's AES-GCM cipher returns `{:ok, :error}` when the tag check fails.
  defp normalize_decrypt_result({:ok, plaintext}) when is_binary(plaintext), do: {:ok, plaintext}
  defp normalize_decrypt_result({:ok, _authentication_failed}), do: {:error, :decryption_failed}
  defp normalize_decrypt_result(:error), do: {:error, :decryption_failed}

  defp normalize_decrypt_result({:error, %Cloak.MissingCipher{}}),
    do: {:error, :decryption_failed}

  defp normalize_decrypt_result({:error, error}), do: raise(error)

  @doc """
  Gets the encryption key from application configuration.

  This function is called by Cloak to get the encryption key at runtime.
  """
  def get_encryption_key do
    key = Application.get_env(:tango, :encryption_key)

    case key do
      nil ->
        raise ArgumentError, "Tango encryption key not configured. Set :encryption_key in config."

      key when byte_size(key) == 32 ->
        key

      key ->
        case Base.decode64(key) do
          {:ok, decoded} when byte_size(decoded) == 32 ->
            decoded

          {:ok, decoded} ->
            raise ArgumentError,
                  "Decoded key must be 32 bytes, got #{byte_size(decoded)} bytes"

          :error ->
            raise ArgumentError,
                  "Key must be 32 bytes or valid base64-encoded 32 bytes, got #{byte_size(key)} bytes"
        end
    end
  end
end
