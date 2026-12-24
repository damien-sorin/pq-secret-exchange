// This protocol's output length is fixed; changing it affects interoperability.
const SHARED_SECRET_BYTES = 32;

/**
 * Derive final shared secret from dual-entropy hybrid scheme
 * Combines ML-KEM (quantum-resistant) + X25519 (classical proven)
 * 
 * @param {Object} params - {
 *   pqSharedSecretA, pqSharedSecretB,     // ML-KEM shared secrets (Alice/Bob order)
 *   classicalSharedSecret,                 // X25519 shared secret
 *   nonceA, nonceB,                        // Fresh nonces (prevent replay)
 *   publicBundleA, publicBundleB,          // Public key bundles
 *   ciphertextA, ciphertextB              // Ciphertexts (prevent substitution)
 * }
 * @returns {Promise<Uint8Array>} 256-bit hybrid shared secret
 */
async function deriveHybridSecret(params) {
  const {
    pqSharedSecretA, pqSharedSecretB,
    classicalSharedSecret,
    nonceA, nonceB,
    publicBundleA, publicBundleB,
    ciphertextA, ciphertextB
  } = params;

  // Protocol label for domain separation
  const label = new TextEncoder().encode(
    "Dual-Entropy-Hybrid-ML-KEM-1024-X25519-SHA3-512-v1"
  );

  // Transcript binding all relevant values
  const transcript = concatBytes(
    label,
    pqSharedSecretA,              // ✓ Quantum-resistant component
    pqSharedSecretB,              // ✓ Role-ordered (prevents role confusion)
    classicalSharedSecret,         // ✓ Classical component
    nonceA, nonceB,                // ✓ Replay prevention
    publicBundleA, publicBundleB, // ✓ Party identification
    ciphertextA, ciphertextB      // ✓ Ciphertext binding
  );

  // Final hash to symmetric key (256-bit)
  const hashBuffer = await crypto.subtle.digest('SHA-512', transcript);
  return new Uint8Array(hashBuffer.slice(0, SHARED_SECRET_BYTES));
}
