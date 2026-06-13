// Binding Java de pqc-vault-tfm via la Foreign Function & Memory API
// (java.lang.foreign, final desde JDK 22). Sin dependencias externas.
//
// Compilar y ejecutar (JDK 22+):
//   java --enable-native-access=ALL-UNNAMED PqcVault.java
//
// La libreria nativa (pqc_vault_ffi.dll / libpqc_vault_ffi.so) debe estar en
// java.library.path o junto al fichero (ver System.load mas abajo).

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

public class PqcVault {

    public static class PqcException extends RuntimeException {
        public PqcException(String message) { super(message); }
    }

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LIB = SymbolLookup.libraryLookup(
            Path.of(System.getProperty("pqc.lib",
                    "../../target/release/pqc_vault_ffi.dll")),
            Arena.global());

    private static MethodHandle handle(String name, FunctionDescriptor desc) {
        return LINKER.downcallHandle(LIB.find(name).orElseThrow(), desc);
    }

    private static final FunctionDescriptor RET_PTR =
            FunctionDescriptor.of(ValueLayout.ADDRESS);
    private static final FunctionDescriptor PTR_TO_PTR =
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS);
    private static final FunctionDescriptor PTR2_TO_PTR =
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS);

    private static final MethodHandle VERSION  = handle("pqc_version", RET_PTR);
    private static final MethodHandle KP_GEN   = handle("pqc_keypair_generate", RET_PTR);
    private static final MethodHandle KP_PK    = handle("pqc_keypair_public_key", PTR_TO_PTR);
    private static final MethodHandle SEAL     = handle("pqc_seal", PTR2_TO_PTR);
    private static final MethodHandle OPEN     = handle("pqc_open", PTR2_TO_PTR);
    private static final MethodHandle SGN_GEN  = handle("pqc_signer_generate", RET_PTR);
    private static final MethodHandle SIGN     = handle("pqc_sign", PTR2_TO_PTR);
    private static final MethodHandle VERIFY   = handle("pqc_verify", PTR2_TO_PTR);
    private static final MethodHandle BB84     = handle("pqc_bb84",
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_DOUBLE, ValueLayout.JAVA_DOUBLE, ValueLayout.JAVA_DOUBLE));
    private static final MethodHandle FREE     = handle("pqc_free",
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    /** Invoca, desempaqueta el sobre {"ok":...}|{"err":...} y libera la cadena. */
    private static String call(MethodHandle fn, Object... args) {
        try (Arena arena = Arena.ofConfined()) {
            Object[] nativeArgs = new Object[args.length];
            for (int i = 0; i < args.length; i++) {
                nativeArgs[i] = args[i] instanceof String s
                        ? arena.allocateFrom(s) : args[i];
            }
            MemorySegment raw = (MemorySegment) fn.invokeWithArguments(nativeArgs);
            try {
                String json = raw.reinterpret(Long.MAX_VALUE).getString(0);
                // Sobre minimalista: extraemos "ok" o lanzamos "err" sin
                // dependencias JSON (los valores son objetos o cadenas).
                if (json.startsWith("{\"err\":")) {
                    throw new PqcException(json.substring(8, json.length() - 2));
                }
                return json.substring(6, json.length() - 1); // {"ok": X } -> X
            } finally {
                FREE.invokeExact(raw);
            }
        } catch (PqcException e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    private static String unquote(String s) {
        return s.startsWith("\"") ? s.substring(1, s.length() - 1) : s;
    }

    // --- API publica --------------------------------------------------------

    public static String version()                { return unquote(call(VERSION)); }
    /** Par de claves ML-KEM-768 (JSON). El campo secret_seed es sensible. */
    public static String keypairGenerate()        { return call(KP_GEN); }
    public static String keypairPublicKey(String keypairJson) {
        return unquote(call(KP_PK, keypairJson));
    }
    /** Cifra hacia una clave publica. El emisor no necesita secretos. */
    public static String seal(String publicKeyB64, String plaintext) {
        return call(SEAL, publicKeyB64, plaintext);
    }
    public static String open(String keypairJson, String sealedJson) {
        return unquote(call(OPEN, keypairJson, sealedJson));
    }
    /** Identidad de firma ML-DSA-65 (semilla base64, sensible). */
    public static String signerGenerate()         { return unquote(call(SGN_GEN)); }
    public static String sign(String seedB64, String message) {
        return call(SIGN, seedB64, message);
    }
    /** Verifica con la clave publica embebida (modelo blockchain). */
    public static boolean verify(String message, String signedJson) {
        return Boolean.parseBoolean(call(VERIFY, message, signedJson));
    }
    /** Simulacion BB84 (JSON). Lanza PqcException si se detecta espionaje. */
    public static String bb84(int qubits, double bitFlip, double eavesdrop, double threshold) {
        return call(BB84, qubits, bitFlip, eavesdrop, threshold);
    }

    // --- Demostracion ---------------------------------------------------------

    public static void main(String[] args) {
        System.out.println("== pqc-vault-tfm v" + version() + " desde Java ==\n");

        // 1) Cifrado de clave publica: Alice cifra hacia Bob.
        String bob = keypairGenerate();              // Bob guarda esto (secreto)
        String bobPk = keypairPublicKey(bob);        // Bob publica esto
        String sealed = seal(bobPk, "transferencia 1000 EUR");   // Alice
        System.out.println("[1] cifrado : " + open(bob, sealed));

        // 2) Firma digital con verificacion independiente.
        String identidad = signerGenerate();
        String firmado = sign(identidad, "tx: A paga 50 a B");
        System.out.println("[2] firma OK: " + verify("tx: A paga 50 a B", firmado));
        System.out.println("    tamper  : " + verify("tx: A paga 9999 a B", firmado));

        // 3) BB84: canal limpio vs espia.
        System.out.println("[3] BB84    : " + bb84(2000, 0.02, 0.0, 0.11));
        try {
            bb84(2000, 0.0, 1.0, 0.11);
        } catch (PqcException e) {
            System.out.println("    espia detectado: " + e.getMessage());
        }
    }
}
