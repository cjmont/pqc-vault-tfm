"""Demostracion de pqc-vault-tfm desde Python. Ejecutar: python demo.py"""
import pqc_vault as pqc

print(f"== pqc-vault-tfm v{pqc.version()} desde Python ==\n")

# 1) Cifrado de clave publica: Alice cifra hacia Bob.
bob = pqc.keypair_generate()                    # Bob guarda esto (secreto)
bob_pk = pqc.keypair_public_key(bob)            # Bob publica esto
sealed = pqc.seal(bob_pk, "transferencia 1000 EUR")   # Alice, sin secretos
print("[1] cifrado :", pqc.open_sealed(bob, sealed))

# 2) Firma digital con verificacion independiente.
identidad = pqc.signer_generate()
firmado = pqc.sign(identidad, "tx: A paga 50 a B")
print("[2] firma OK:", pqc.verify("tx: A paga 50 a B", firmado))
print("    tamper  :", pqc.verify("tx: A paga 9999 a B", firmado))

# 3) BB84: canal limpio vs espia.
r = pqc.bb84(2000, bit_flip=0.02)
print(f"[3] BB84 QBER={r['qber']:.4f}, clave de {len(r['shared_key_b64'])} chars b64")
try:
    pqc.bb84(2000, eavesdrop=1.0)
except pqc.PqcError as e:
    print("    espia detectado:", e)
