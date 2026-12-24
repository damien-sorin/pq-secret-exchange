/**
 * Encode bytes as Base64 for transport/display
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function encodeBase64(bytes) {
  const binary = String.fromCharCode(...bytes);
  return btoa(binary);
}

/**
 * Decode Base64 to bytes
 * @param {string} b64
 * @returns {Uint8Array}
 */
function decodeBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Concatenate byte arrays
 * @param {...Uint8Array} arrays
 * @returns {Uint8Array}
 */
function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

/**
 * Compare two byte arrays for equality
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function constantTimeEquals(a, b) {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a[i] ^ b[i];
  }
  return result === 0;
}

/**
 * Encode bytes to alphabet (for SAS fingerprint, password display, etc.)
 * @param {Uint8Array} bytes
 * @param {string} alphabet - Character set to use
 * @param {number} maxLength - Maximum output length (0 = unlimited)
 * @returns {string}
 */
function encodeToAlphabet(bytes, alphabet, maxLength = 0) {
  if (!alphabet || alphabet.length === 0) {
    alphabet = "0123456789"; // Default: decimal
  }
  
  const base = alphabet.length;
  let result = "";
  
  for (let i = 0; i < bytes.length; i++) {
    if (maxLength > 0 && result.length >= maxLength) break;
    result += alphabet[bytes[i] % base];
  }
  
  return result || "0";
}
