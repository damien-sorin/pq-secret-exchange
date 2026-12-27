const ClassicalKeyExchange = {
  isRSA(algorithm) {
    return RSAOAEP.isAlgorithm(algorithm);
  },

  isSupported(algorithm) {
    return this.isRSA(algorithm) || ['X25519', 'X448', 'P-384', 'P-521'].includes(algorithm);
  },

  getConstants(algorithm) {
    if (this.isRSA(algorithm)) {
      return { ...RSAOAEP.getConstants(algorithm), contributionSize: 32, sharedSecretSize: 64 };
    }
    return { ...ClassicalECDH.getConstants(algorithm), ciphertextSize: 0 };
  }
};

Object.freeze(ClassicalKeyExchange);
