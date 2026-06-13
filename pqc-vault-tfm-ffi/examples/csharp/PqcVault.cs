// Binding C# de pqc-vault-tfm via P/Invoke (sin dependencias externas).
// Cada llamada FFI devuelve un sobre JSON {"ok": ...} | {"err": ...}.
using System.Runtime.InteropServices;
using System.Text.Json;

namespace PqcVaultTfm;

public sealed class PqcException(string message) : Exception(message);

public static class PqcVault
{
    private const string Lib = "pqc_vault_ffi"; // .dll / .so / .dylib segun SO

    [DllImport(Lib)] private static extern IntPtr pqc_version();
    [DllImport(Lib)] private static extern IntPtr pqc_keypair_generate();
    [DllImport(Lib)] private static extern IntPtr pqc_keypair_public_key(string keypairJson);
    [DllImport(Lib)] private static extern IntPtr pqc_seal(string publicKeyB64, string plaintext);
    [DllImport(Lib)] private static extern IntPtr pqc_open(string keypairJson, string sealedJson);
    [DllImport(Lib)] private static extern IntPtr pqc_signer_generate();
    [DllImport(Lib)] private static extern IntPtr pqc_signer_public_key(string seedB64);
    [DllImport(Lib)] private static extern IntPtr pqc_sign(string seedB64, string message);
    [DllImport(Lib)] private static extern IntPtr pqc_verify(string message, string signedJson);
    [DllImport(Lib)] private static extern IntPtr pqc_bb84(uint qubits, double bitFlip, double eavesdrop, double threshold);
    [DllImport(Lib)] private static extern void pqc_free(IntPtr ptr);

    /// Desempaqueta el sobre {"ok":...}|{"err":...} y libera la cadena nativa.
    private static JsonElement Call(IntPtr raw)
    {
        try
        {
            var json = Marshal.PtrToStringUTF8(raw)!;
            var envelope = JsonDocument.Parse(json).RootElement;
            if (envelope.TryGetProperty("err", out var err))
                throw new PqcException(err.GetString()!);
            return envelope.GetProperty("ok").Clone();
        }
        finally { pqc_free(raw); }
    }

    public static string Version() => Call(pqc_version()).GetString()!;

    /// Par de claves ML-KEM-768. El campo secret_seed es material sensible.
    public static JsonElement KeypairGenerate() => Call(pqc_keypair_generate());

    public static string KeypairPublicKey(JsonElement keypair) =>
        Call(pqc_keypair_public_key(keypair.GetRawText())).GetString()!;

    /// Cifra hacia una clave publica. El emisor no necesita secretos.
    public static JsonElement Seal(string publicKeyB64, string plaintext) =>
        Call(pqc_seal(publicKeyB64, plaintext));

    public static string Open(JsonElement keypair, JsonElement sealedBlob) =>
        Call(pqc_open(keypair.GetRawText(), sealedBlob.GetRawText())).GetString()!;

    /// Identidad de firma ML-DSA-65 (semilla base64, sensible).
    public static string SignerGenerate() => Call(pqc_signer_generate()).GetString()!;

    public static string SignerPublicKey(string seedB64) =>
        Call(pqc_signer_public_key(seedB64)).GetString()!;

    public static JsonElement Sign(string seedB64, string message) =>
        Call(pqc_sign(seedB64, message));

    /// Verifica con la clave publica embebida (modelo blockchain).
    public static bool Verify(string message, JsonElement signed) =>
        Call(pqc_verify(message, signed.GetRawText())).GetBoolean();

    /// Simulacion BB84. Lanza PqcException si se detecta espionaje.
    public static JsonElement Bb84(uint qubits = 2000, double bitFlip = 0,
                                   double eavesdrop = 0, double threshold = 0.11) =>
        Call(pqc_bb84(qubits, bitFlip, eavesdrop, threshold));
}
