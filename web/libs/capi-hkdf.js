const HKDF = {
  getHash(algorithm) {
    if (algorithm === 'HKDF-SHA-512') return getSha512();
    if (algorithm === 'HKDF-SHA3-512') return getSha3_512();
    throw new Error(`Unsupported HKDF algorithm: ${algorithm}`);
  },

  maxBytes(algorithm) {
    return 255 * this.getHash(algorithm).outputLen;
  },

  extract(algorithm, ikm, salt) {
    return NobleHashes.extract(this.getHash(algorithm), ikm, salt);
  },

  expand(algorithm, key, info, length) {
    return NobleHashes.expand(this.getHash(algorithm), key, info, length);
  }
};

Object.freeze(HKDF);
