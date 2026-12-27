/**
 * Post-Quantum Key Encapsulation Mechanism (ML-KEM)
 * Standard: NIST FIPS 203
 */
class PostQuantumKEM {
  /**
   * Generate an ML-KEM keypair
   * @param {EntropyPool} entropyPool - Entropy pool for randomness
   * @returns {Object} { publicKey, secretKey }
   */
  static getAlgorithm(algorithm = 'ML-KEM-1024') {
    if (algorithm === 'ML-KEM-768') return MLKEM768;
    if (algorithm === 'ML-KEM-1024') return MLKEM1024;
    throw new Error(`Unsupported post-quantum algorithm: ${algorithm}`);
  }

  static keygen(entropyPool, algorithm = 'ML-KEM-1024') {
    const kem = this.getAlgorithm(algorithm);
    const seed = generateSeed(`mlkem-keygen:${algorithm}`, kem.lengths.seed, entropyPool);
    try {
      const { publicKey, secretKey } = kem.keygen(seed);
      return { publicKey, secretKey, algorithm };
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
  static encapsulate(publicKey, entropyPool, algorithm = 'ML-KEM-1024') {
    const kem = this.getAlgorithm(algorithm);
    const seed = generateSeed(`mlkem-encap:${algorithm}`, kem.lengths.msgRand, entropyPool);
    try {
      const { cipherText, sharedSecret } = kem.encapsulate(publicKey, seed);
      return { ciphertext: cipherText, sharedSecret, algorithm };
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
  static decapsulate(ciphertext, secretKey, algorithm = 'ML-KEM-1024') {
    const sharedSecret = this.getAlgorithm(algorithm).decapsulate(ciphertext, secretKey);
    
    return {
      sharedSecret: sharedSecret,
      algorithm
    };
  }

  /**
   * Get constants for this scheme
   * @returns {Object}
   */
  static getConstants(algorithm = 'ML-KEM-1024') {
    const kem = this.getAlgorithm(algorithm);
    return {
      publicKeySize: kem.lengths.publicKey,
      ciphertextSize: kem.lengths.cipherText,
      sharedSecretSize: 32,
    };
  }
}
