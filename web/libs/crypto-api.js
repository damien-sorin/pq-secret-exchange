const CryptoAPI = {
  // Core classes
  EntropyPool,
  PostQuantumKEM,
  ClassicalECDH,
  
  // Key derivation
  SHARED_SECRET_BYTES,
  generateSeed,
  deriveHybridSecrets,
  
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
