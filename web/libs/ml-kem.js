/**
 * Post-Quantum Key Encapsulation Mechanism (ML-KEM-1024)
 * Standards: NIST FIPS 203, provides 256-bit security against quantum attacks
 */
class PostQuantumKEM {
  /**
   * Generate ML-KEM-1024 keypair
   * @param {EntropyPool} entropyPool - Entropy pool for randomness
   * @returns {Object} { publicKey, secretKey }
   */
  static keygen(entropyPool) {
    const seed = generateSeed("mlkem-keygen-seed", MLKEM1024.lengths.seed, entropyPool);
    try {
      const { publicKey, secretKey } = MLKEM1024.keygen(seed);
      return { publicKey, secretKey, algorithm: "ML-KEM-1024" };
    } finally {
      seed.fill(0);
    }
  }

  /**
   * Encapsulate a shared secret for a public key
   * @param {Uint8Array} publicKey - ML-KEM public key
   * @param {EntropyPool} entropyPool - Entropy pool for randomness
   * @returns {Object} { ciphertext, sharedSecret }
   */
  static encapsulate(publicKey, entropyPool) {
    const seed = generateSeed("mlkem-encap-seed", MLKEM1024.lengths.msgRand, entropyPool);
    try {
      const { cipherText, sharedSecret } = MLKEM1024.encapsulate(publicKey, seed);
      return { ciphertext: cipherText, sharedSecret, algorithm: "ML-KEM-1024" };
    } finally {
      seed.fill(0);
    }
  }

  /**
   * Decapsulate a ciphertext to recover shared secret
   * @param {Uint8Array} ciphertext - ML-KEM ciphertext
   * @param {Uint8Array} secretKey - ML-KEM secret key
   * @returns {Object} { sharedSecret }
   */
  static decapsulate(ciphertext, secretKey) {
    const sharedSecret = MLKEM1024.decapsulate(ciphertext, secretKey);
    
    return {
      sharedSecret: sharedSecret,
      algorithm: "ML-KEM-1024"
    };
  }

  /**
   * Get constants for this scheme
   * @returns {Object}
   */
  static getConstants() {
    return {
      publicKeySize: MLKEM1024.lengths.publicKey,
      ciphertextSize: MLKEM1024.lengths.cipherText,
      sharedSecretSize: 32,
      securityBits: 256
    };
  }
}
