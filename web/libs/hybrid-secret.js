// This protocol's output length is fixed; changing it affects interoperability.
const SHARED_SECRET_BYTES = 32;

async function deriveHybridSecrets(params) {
  const {
    pqSharedSecretA, pqSharedSecretB, classicalSharedSecret,
    publicBundleA, publicBundleB, ciphertextA, ciphertextB
  } = params;
  for (const [value, length] of [
    [pqSharedSecretA, 32], [pqSharedSecretB, 32], [classicalSharedSecret, 32],
    [publicBundleA, 1632], [publicBundleB, 1632],
    [ciphertextA, 1568], [ciphertextB, 1568]
  ]) {
    if (!value || value.length !== length) throw new Error('Invalid hybrid derivation input length');
  }

  const encoder = new TextEncoder();
  const transcript = concatBytes(
    encoder.encode('PQ-Secret-Exchange-HKDF-SHA512-v1'),
    publicBundleA, publicBundleB, ciphertextA, ciphertextB
  );
  const ikm = concatBytes(pqSharedSecretA, pqSharedSecretB, classicalSharedSecret);
  let prk;
  try {
    const salt = new Uint8Array(await crypto.subtle.digest('SHA-512', transcript));
    prk = HKDF_SHA512.extract(ikm, salt);
    return {
      secret: HKDF_SHA512.expand(prk, encoder.encode('shared-secret'), SHARED_SECRET_BYTES),
      sasMaterial: HKDF_SHA512.expand(prk, encoder.encode('sas'), SHARED_SECRET_BYTES)
    };
  } finally {
    ikm.fill(0);
    if (prk) prk.fill(0);
  }
}
