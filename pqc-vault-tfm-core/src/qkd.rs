//! Modulo `qkd`: simulacion del protocolo BB84 en Rust puro.
//!
//! Implementa las siete fases del protocolo BB84 (Bennett y Brassard, 1984)
//! modelando su comportamiento estadistico a partir de sus reglas
//! probabilisticas fundamentales, sin dependencias de simulacion cuantica
//! externa, lo que mantiene la libreria autocontenida y compilable a WASM.
//!
//! ```
//! use pqc_vault_tfm::qkd::{Bb84, NoiseModel};
//!
//! let result = Bb84::new(2000)
//!     .noise(NoiseModel::noisy(0.03))
//!     .threshold(0.11)
//!     .run()
//!     .expect("canal seguro");
//!
//! assert_eq!(result.shared_key.len(), 32); // 256 bits
//! ```

use crate::error::{PqcError, Result};
use sha2::{Digest, Sha256};

/// Numero de qubits por defecto (configurable). Tras el sifting (~50 %) y la
/// reserva de muestra de QBER (~25 %) deja holgadamente mas de 256 bits.
pub const DEFAULT_QUBITS: usize = 2000;
/// Umbral de QBER por defecto. Cota de seguridad teorica del protocolo
/// (Shor y Preskill, 2000): por debajo de ~11 % se garantiza clave secreta.
pub const DEFAULT_THRESHOLD: f64 = 0.11;
/// Fraccion de bits tamizados reservada para estimar el QBER.
const QBER_SAMPLE_FRACTION: f64 = 0.25;

/// Las dos bases conjugadas del protocolo BB84.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Basis {
    /// Base rectilinea {|0>, |1>}.
    Rectilinear,
    /// Base diagonal {|+>, |->}.
    Diagonal,
}

/// Modelo de canal cuantico. Separa el ruido benigno del canal de la actividad
/// de un eventual espia (Eve), lo que permite estudiar ambos efectos de forma
/// aislada en la evaluacion.
#[derive(Clone, Copy, Debug)]
pub struct NoiseModel {
    /// Probabilidad de inversion de bit por ruido intrinseco del canal.
    pub bit_flip_probability: f64,
    /// Probabilidad de que Eve intercepte y reenvie cada qubit (intercept-resend).
    pub eavesdrop_probability: f64,
}

impl NoiseModel {
    /// Canal ideal: sin ruido ni espia.
    pub fn perfect() -> Self {
        Self { bit_flip_probability: 0.0, eavesdrop_probability: 0.0 }
    }

    /// Canal con ruido benigno de probabilidad `p`, sin espia.
    pub fn noisy(p: f64) -> Self {
        Self { bit_flip_probability: p.clamp(0.0, 1.0), eavesdrop_probability: 0.0 }
    }

    /// Canal con un espia que intercepta una fraccion `p` de los qubits.
    pub fn with_eavesdropper(p: f64) -> Self {
        Self { bit_flip_probability: 0.0, eavesdrop_probability: p.clamp(0.0, 1.0) }
    }

    /// Canal con ambos parametros explicitos.
    pub fn new(bit_flip_probability: f64, eavesdrop_probability: f64) -> Self {
        Self {
            bit_flip_probability: bit_flip_probability.clamp(0.0, 1.0),
            eavesdrop_probability: eavesdrop_probability.clamp(0.0, 1.0),
        }
    }
}

impl Default for NoiseModel {
    fn default() -> Self {
        Self::perfect()
    }
}

/// Resultado de una ejecucion completa del protocolo BB84.
#[derive(Clone, Debug)]
pub struct Bb84Result {
    /// Clave compartida destilada (32 bytes / 256 bits) tras amplificacion de
    /// privacidad con SHA-256.
    pub shared_key: Vec<u8>,
    /// Tasa de error cuantico de bits observada en la muestra de verificacion.
    pub qber: f64,
    /// `true` si el QBER supero el umbral configurado (canal comprometido).
    pub eavesdropper_detected: bool,
    /// Numero de bits que sobrevivieron al sifting.
    pub sifted_bits: usize,
    /// Numero de bits usados como muestra para estimar el QBER.
    pub sample_bits: usize,
}

/// Constructor (builder) del protocolo BB84.
///
/// Patron idiomatico de Rust que permite configurar de forma legible el numero
/// de qubits, el modelo de ruido y el umbral de QBER.
#[derive(Clone, Debug)]
pub struct Bb84 {
    num_qubits: usize,
    noise: NoiseModel,
    threshold: f64,
}

impl Bb84 {
    /// Crea un protocolo con `num_qubits` qubits iniciales.
    pub fn new(num_qubits: usize) -> Self {
        Self { num_qubits, noise: NoiseModel::perfect(), threshold: DEFAULT_THRESHOLD }
    }

    /// Configura el modelo de ruido del canal.
    pub fn noise(mut self, noise: NoiseModel) -> Self {
        self.noise = noise;
        self
    }

    /// Configura el umbral de QBER (por defecto 0,11).
    pub fn threshold(mut self, threshold: f64) -> Self {
        self.threshold = threshold.clamp(0.0, 1.0);
        self
    }

    /// Ejecuta las siete fases del protocolo. Devuelve `Err(QkdCompromised)` si
    /// el QBER supera el umbral (RF6).
    pub fn run(&self) -> Result<Bb84Result> {
        let n = self.num_qubits;

        // --- Fase 1: preparacion (Alice) -------------------------------------
        // n bits aleatorios + n bases aleatorias, con CSPRNG del sistema (OsRng).
        let alice_bits = random_bits(n);
        let alice_bases = random_bases(n);

        // --- Fase 2 y 3: transmision (canal con ruido/Eve) + medicion (Bob) ---
        let bob_bases = random_bases(n);
        let eve_bases = random_bases(n);
        let eve_bits = random_bits(n); // resultado aleatorio de Eve si mide en base erronea
        let channel_flip = random_probabilities(n);
        let eve_intercept = random_probabilities(n);
        let bob_random = random_bits(n); // resultado aleatorio de Bob si la base difiere

        let mut bob_bits = vec![0u8; n];
        for i in 0..n {
            // Estado tal y como lo prepara Alice, posiblemente perturbado por Eve.
            let (effective_bit, effective_basis) = if eve_intercept[i] < self.noise.eavesdrop_probability {
                // Eve mide en su base. Si coincide con la de Alice, no perturba;
                // si difiere, reenvia un estado en base erronea con bit aleatorio.
                if eve_bases[i] == alice_bases[i] {
                    (alice_bits[i], alice_bases[i])
                } else {
                    (eve_bits[i], eve_bases[i])
                }
            } else {
                (alice_bits[i], alice_bases[i])
            };

            // Bob mide en su base elegida.
            let mut measured = if bob_bases[i] == effective_basis {
                effective_bit
            } else {
                // Base discordante -> resultado aleatorio (incertidumbre de Heisenberg).
                bob_random[i]
            };

            // Ruido intrinseco del canal: inversion de bit con probabilidad dada.
            if channel_flip[i] < self.noise.bit_flip_probability {
                measured ^= 1;
            }
            bob_bits[i] = measured;
        }

        // --- Fase 4: sifting (descartar bases discordantes) ------------------
        let mut sifted: Vec<(u8, u8)> = Vec::with_capacity(n / 2);
        for i in 0..n {
            if alice_bases[i] == bob_bases[i] {
                sifted.push((alice_bits[i], bob_bits[i]));
            }
        }
        let sifted_bits = sifted.len();

        // --- Fase 5: estimacion del QBER (muestra publica) -------------------
        let sample_size = ((sifted_bits as f64) * QBER_SAMPLE_FRACTION) as usize;
        let qber = if sample_size == 0 {
            0.0
        } else {
            let mismatches = sifted[..sample_size]
                .iter()
                .filter(|(a, b)| a != b)
                .count();
            mismatches as f64 / sample_size as f64
        };
        let eavesdropper_detected = qber > self.threshold;

        // RF6: abortar si el canal esta comprometido.
        if eavesdropper_detected {
            return Err(PqcError::QkdCompromised { qber, threshold: self.threshold });
        }

        // --- Fases 6 y 7: reconciliacion implicita + amplificacion privacidad -
        // Los bits restantes (no usados en la muestra) destilan la clave.
        let remaining: Vec<u8> = sifted[sample_size..].iter().map(|(a, _)| *a).collect();
        if remaining.len() < 256 {
            return Err(PqcError::QkdInsufficientBits {
                available: remaining.len(),
                needed: 256,
            });
        }

        // Amplificacion de privacidad: SHA-256 sobre los bits supervivientes
        // -> clave de 32 bytes con entropia cercana a la maxima.
        let mut hasher = Sha256::new();
        hasher.update(&remaining);
        let shared_key = hasher.finalize().to_vec();

        Ok(Bb84Result {
            shared_key,
            qber,
            eavesdropper_detected,
            sifted_bits,
            sample_bits: sample_size,
        })
    }
}

// --- Utilidades de aleatoriedad criptografica (OsRng via getrandom) ---------

fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("CSPRNG del sistema operativo no disponible");
}

/// Genera `n` bits aleatorios (0 o 1).
fn random_bits(n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    fill_random(&mut bytes);
    bytes.iter().map(|b| b & 1).collect()
}

/// Genera `n` bases aleatorias.
fn random_bases(n: usize) -> Vec<Basis> {
    let mut bytes = vec![0u8; n];
    fill_random(&mut bytes);
    bytes
        .iter()
        .map(|b| if b & 1 == 0 { Basis::Rectilinear } else { Basis::Diagonal })
        .collect()
}

/// Genera `n` valores en [0,1) para decisiones probabilisticas.
fn random_probabilities(n: usize) -> Vec<f64> {
    let mut bytes = vec![0u8; n * 2];
    fill_random(&mut bytes);
    (0..n)
        .map(|i| {
            let v = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
            v as f64 / u16::MAX as f64
        })
        .collect()
}
