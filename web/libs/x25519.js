class ClassicalECDH {
  static keygen(entropyPool) {
    const secretKey = generateSeed("x25519-sk", 32, entropyPool);
    const publicKey = NobleCurves.x25519.getPublicKey(secretKey);

    return { publicKey, secretKey, algorithm: "X25519" };
  }

  static computeSharedSecret(secretKey, publicKey) {
    const sharedSecret = NobleCurves.x25519.getSharedSecret(secretKey, publicKey);

    return { sharedSecret, algorithm: "X25519" };
  }

  static getConstants() {
    return {
      publicKeySize: 32,
      secretKeySize: 32,
      sharedSecretSize: 32,
      securityBits: 128
    };
  }
}
