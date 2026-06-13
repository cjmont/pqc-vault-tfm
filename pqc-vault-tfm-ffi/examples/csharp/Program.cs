// Demostracion de pqc-vault-tfm desde C#. Ejecutar: dotnet run
using PqcVaultTfm;

Console.WriteLine($"== pqc-vault-tfm v{PqcVault.Version()} desde C# ==\n");

// 1) Cifrado de clave publica: Alice cifra hacia Bob.
var bob = PqcVault.KeypairGenerate();           // Bob guarda esto (secreto)
var bobPk = PqcVault.KeypairPublicKey(bob);     // Bob publica esto
var sealedBlob = PqcVault.Seal(bobPk, "transferencia 1000 EUR");  // Alice
Console.WriteLine($"[1] cifrado : {PqcVault.Open(bob, sealedBlob)}");

// 2) Firma digital con verificacion independiente.
var identidad = PqcVault.SignerGenerate();
var firmado = PqcVault.Sign(identidad, "tx: A paga 50 a B");
Console.WriteLine($"[2] firma OK: {PqcVault.Verify("tx: A paga 50 a B", firmado)}");
Console.WriteLine($"    tamper  : {PqcVault.Verify("tx: A paga 9999 a B", firmado)}");

// 3) BB84: canal limpio vs espia.
var r = PqcVault.Bb84(2000, bitFlip: 0.02);
Console.WriteLine($"[3] BB84 QBER={r.GetProperty("qber").GetDouble():F4}");
try { PqcVault.Bb84(2000, eavesdrop: 1.0); }
catch (PqcException e) { Console.WriteLine($"    espia detectado: {e.Message}"); }
