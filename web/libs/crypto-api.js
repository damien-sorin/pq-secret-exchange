const CryptoAPI = {
  // Core classes
  EntropyPool,
  PostQuantumKEM,
  ClassicalECDH,
  ClassicalKeyExchange,
  RSAOAEP,
  
  // Randomness
  getSecureRandomValues(bytes) {
    return getSecureRandomValues(bytes);
  },
  generateSeed,

  // Key derivation
  deriveHybridSecrets,
  KeyDerivation,
  sampleSharedSecret,
  
  // Hash functions
  shake256,
  sha3_256,
  sha3_512,
  
  // Encoding
  encodeBase64,
  decodeBase64,
  concatBytes,
  constantTimeEquals,
  encodeToAlphabet,
};

Object.freeze(CryptoAPI);
