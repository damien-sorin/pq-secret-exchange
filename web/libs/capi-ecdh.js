class ClassicalECDH {
  static getAlgorithm(algorithm = 'X25519') {
    const curves = {
      X25519: NobleCurves.x25519,
      X448: NobleCurves.x448,
      'P-384': NobleCurves.p384,
      'P-521': NobleCurves.p521,
    };
    if (!Object.hasOwn(curves, algorithm)) throw new Error(`Unsupported classical algorithm: ${algorithm}`);
    return curves[algorithm];
  }

  static keygen(entropyPool, algorithm = 'X25519') {
    const curve = this.getAlgorithm(algorithm);
    const seed = generateSeed(`classical-keygen:${algorithm}`, curve.lengths.seed, entropyPool);
    try {
      const secretKey = curve.utils.randomSecretKey(seed).slice();
      return { publicKey: curve.getPublicKey(secretKey), secretKey, algorithm };
    } finally {
      seed.fill(0);
    }
  }

  static computeSharedSecret(secretKey, publicKey, algorithm = 'X25519') {
    const shared = this.getAlgorithm(algorithm).getSharedSecret(secretKey, publicKey);
    const sharedSecret = algorithm.startsWith('P-') ? shared.slice(1) : shared;
    return { sharedSecret, algorithm };
  }

  static getConstants(algorithm = 'X25519') {
    const { lengths } = this.getAlgorithm(algorithm);
    return { publicKeySize: lengths.publicKey, secretKeySize: lengths.secretKey,
      sharedSecretSize: lengths.secretKey };
  }
}
