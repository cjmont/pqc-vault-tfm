// Tipos de error semanticos de pqc-vault-tfm (paridad con el modulo error.rs).

/** Codigos de error de la libreria. */
export const ErrorCode = Object.freeze({
  QKD_COMPROMISED: 'QKD_COMPROMISED',
  QKD_INSUFFICIENT_BITS: 'QKD_INSUFFICIENT_BITS',
  ENCRYPTION: 'ENCRYPTION',
  DECRYPTION: 'DECRYPTION',
  SIGNING: 'SIGNING',
  VERIFICATION: 'VERIFICATION',
  INVALID_KEY: 'INVALID_KEY',
  SERIALIZATION: 'SERIALIZATION',
});

/**
 * Error unificado de la libreria. La propiedad `code` permite al consumidor
 * distinguir la naturaleza del fallo (canal QKD comprometido, cifrado, firma...).
 */
export class PqcError extends Error {
  /**
   * @param {string} code  uno de {@link ErrorCode}
   * @param {string} message  descripcion legible
   * @param {object} [details]  datos adicionales (p. ej. { qber, threshold })
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'PqcError';
    this.code = code;
    this.details = details;
  }

  static qkdCompromised(qber, threshold) {
    return new PqcError(
      ErrorCode.QKD_COMPROMISED,
      `canal QKD comprometido: QBER=${qber.toFixed(4)} supera el umbral ${threshold.toFixed(4)}`,
      { qber, threshold },
    );
  }

  static qkdInsufficientBits(available, needed) {
    return new PqcError(
      ErrorCode.QKD_INSUFFICIENT_BITS,
      `bits insuficientes tras BB84: disponibles=${available}, necesarios=${needed}`,
      { available, needed },
    );
  }

  static encryption(m) {
    return new PqcError(ErrorCode.ENCRYPTION, `error de cifrado: ${m}`);
  }
  static decryption(m) {
    return new PqcError(ErrorCode.DECRYPTION, `error de descifrado: ${m}`);
  }
  static signing(m) {
    return new PqcError(ErrorCode.SIGNING, `error de firma: ${m}`);
  }
  static verification(m) {
    return new PqcError(ErrorCode.VERIFICATION, `error de verificacion: ${m}`);
  }
  static invalidKey(m) {
    return new PqcError(ErrorCode.INVALID_KEY, `clave invalida: ${m}`);
  }
  static serialization(m) {
    return new PqcError(ErrorCode.SERIALIZATION, `error de serializacion: ${m}`);
  }
}
