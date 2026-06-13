"""Binding Python de pqc-vault-tfm via ctypes (sin dependencias externas).

Carga la libreria nativa (pqc_vault_ffi.dll / .so / .dylib) y expone una API
pythonica. Cada llamada FFI devuelve un sobre JSON {"ok": ...} | {"err": ...}.
"""
import ctypes
import json
import platform
from pathlib import Path


def _lib_name() -> str:
    return {
        "Windows": "pqc_vault_ffi.dll",
        "Darwin": "libpqc_vault_ffi.dylib",
    }.get(platform.system(), "libpqc_vault_ffi.so")


def _load(path: str | None = None) -> ctypes.CDLL:
    candidates = [Path(path)] if path else [
        Path(__file__).parent / _lib_name(),
        Path(__file__).parents[2] / "target" / "release" / _lib_name(),
    ]
    for c in candidates:
        if c.exists():
            return ctypes.CDLL(str(c))
    raise FileNotFoundError(f"no se encontro {_lib_name()} en {candidates}")


_lib = _load()

# Firmas C: todo devuelve char* (sobre JSON); liberar siempre con pqc_free.
for name, argtypes in {
    "pqc_version": [],
    "pqc_keypair_generate": [],
    "pqc_keypair_public_key": [ctypes.c_char_p],
    "pqc_seal": [ctypes.c_char_p, ctypes.c_char_p],
    "pqc_open": [ctypes.c_char_p, ctypes.c_char_p],
    "pqc_signer_generate": [],
    "pqc_signer_public_key": [ctypes.c_char_p],
    "pqc_sign": [ctypes.c_char_p, ctypes.c_char_p],
    "pqc_verify": [ctypes.c_char_p, ctypes.c_char_p],
}.items():
    fn = getattr(_lib, name)
    fn.argtypes = argtypes
    fn.restype = ctypes.c_void_p          # puntero crudo: lo liberamos nosotros

_lib.pqc_bb84.argtypes = [ctypes.c_uint32, ctypes.c_double, ctypes.c_double, ctypes.c_double]
_lib.pqc_bb84.restype = ctypes.c_void_p
_lib.pqc_free.argtypes = [ctypes.c_void_p]
_lib.pqc_free.restype = None


class PqcError(Exception):
    """Error devuelto por la libreria nativa."""


def _call(fn, *args):
    """Invoca una funcion FFI, libera la cadena y desempaqueta el sobre JSON."""
    raw = fn(*[a.encode() if isinstance(a, str) else a for a in args])
    try:
        envelope = json.loads(ctypes.string_at(raw).decode())
    finally:
        _lib.pqc_free(raw)
    if "err" in envelope:
        raise PqcError(envelope["err"])
    return envelope["ok"]


# --- API publica -------------------------------------------------------------

def version() -> str:
    return _call(_lib.pqc_version)


def keypair_generate() -> dict:
    """Par de claves ML-KEM-768. El campo secret_seed es material sensible."""
    return _call(_lib.pqc_keypair_generate)


def keypair_public_key(keypair: dict) -> str:
    return _call(_lib.pqc_keypair_public_key, json.dumps(keypair))


def seal(recipient_public_key_b64: str, plaintext: str) -> dict:
    """Cifra hacia una clave publica. El emisor no necesita secretos."""
    return _call(_lib.pqc_seal, recipient_public_key_b64, plaintext)


def open_sealed(keypair: dict, sealed: dict) -> str:
    """Descifra un blob sellado con el par de claves del destinatario."""
    return _call(_lib.pqc_open, json.dumps(keypair), json.dumps(sealed))


def signer_generate() -> str:
    """Identidad de firma ML-DSA-65 (semilla base64, sensible)."""
    return _call(_lib.pqc_signer_generate)


def signer_public_key(seed_b64: str) -> str:
    return _call(_lib.pqc_signer_public_key, seed_b64)


def sign(seed_b64: str, message: str) -> dict:
    """Firma un mensaje. El resultado es autocontenido (incluye clave publica)."""
    return _call(_lib.pqc_sign, seed_b64, message)


def verify(message: str, signed: dict) -> bool:
    """Verifica con la clave publica embebida (modelo blockchain)."""
    return _call(_lib.pqc_verify, message, json.dumps(signed))


def bb84(num_qubits: int = 2000, bit_flip: float = 0.0,
         eavesdrop: float = 0.0, threshold: float = 0.11) -> dict:
    """Ejecuta la simulacion BB84. Lanza PqcError si se detecta espionaje."""
    return _call(_lib.pqc_bb84, num_qubits, bit_flip, eavesdrop, threshold)
