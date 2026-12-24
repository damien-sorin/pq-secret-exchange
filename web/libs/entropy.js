class EntropyPool extends EventTarget {
  constructor() {
    super();
    this.pool = new Uint8Array(64);
    this.eventCount = 0;
    
    // Initialize with system RNG
    crypto.getRandomValues(this.pool);
  }

  /**
   * Absorb external entropy from various sources
   * @param {Uint8Array} bytes - Entropy bytes to absorb
   */
  absorb(bytes) {
    const timestamp = new TextEncoder().encode(
      `${performance.now()}|${Date.now()}`
    );
    this.pool = sha3_512(concatBytes(this.pool, timestamp, bytes));
    this.eventCount++;
    this.dispatchEvent(new Event('change'));
  }

  /**
   * Absorb pointer entropy (mouse/touch)
   * @param {number} x - X coordinate
   * @param {number} y - Y coordinate
   * @param {number} force - Force/pressure value
   * @param {number} now - Current timestamp
   */
  absorbPointer(x, y, force = 0, now = performance.now()) {
    const buf = new Float64Array([x, y, force, now]);
    this.absorb(new Uint8Array(buf.buffer));
  }

  /**
   * Absorb text entropy
   * @param {string} text - User-provided text
   */
  absorbText(text) {
    this.absorb(new TextEncoder().encode(text));
  }

  /**
   * Get current event count
   * @returns {number}
   */
  getEventCount() {
    return this.eventCount;
  }

  /**
   * Reset to initial state (for testing or resetting)
   */
  reset() {
    crypto.getRandomValues(this.pool);
    this.eventCount = 0;
    this.dispatchEvent(new Event('change'));
  }
}

/**
 * Generate a domain-separated seed combining system RNG and user entropy
 * @param {string} domainLabel - Domain separation label (e.g., "x25519-sk")
 * @param {number} byteLen - Desired output length (default 32)
 * @param {EntropyPool} entropyPool - Entropy pool instance
 * @param {string} userText - Optional user-provided text
 * @returns {Uint8Array} - Deterministic seed of specified length
 */
function generateSeed(domainLabel, byteLen = 32, entropyPool, userText = "") {
  const sysRand = new Uint8Array(32);
  crypto.getRandomValues(sysRand);
  
  const domain = new TextEncoder().encode(domainLabel);
  const userInput = new TextEncoder().encode(userText);
  
  return shake256(
    concatBytes(domain, sysRand, entropyPool.pool, userInput),
    byteLen
  );
}
