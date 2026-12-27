document.getElementById('app').addEventListener('load', async () => {
  const result = document.getElementById('result');
  const app = document.getElementById('app').contentWindow;
  const api = app.eval('CryptoAPI');
  const alphabets = app.eval('ALPHABETS');
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const same = (a, b) => api.constantTimeEquals(a, b);
  try {
    const selection = createTestSelection({
      defaults: 'default algorithm and output configuration',
      platform: 'replaceable Base64 and secure random providers',
      hkdf: 'HKDF comparison and replaceable hash providers',
      'output-limits': 'output alphabets and KDF size limits',
      retries: 'rejection retries and exhaustion',
      matrix: 'all 24 algorithm combinations and transcript binding',
      'rsa-3072': 'RSA-OAEP-3072 two-party exchange',
      'rsa-4096': 'RSA-OAEP-4096 two-party exchange',
      'rsa-8192': 'RSA-OAEP-8192 two-party exchange',
      'rsa-lifecycle': 'RSA live regeneration and stale results',
      'long-output': '3,000-character output for each KDF',
      links: 'complete, partial and invalid configuration links',
      'two-party': '3,000-character two-party UI exchange',
      mismatch: 'configuration mismatch rejection',
    });
    const run = (category) => selection.has(category);
    const loadFrame = (src) => new Promise((resolve) => {
      const frame = document.createElement('iframe');
      frame.hidden = true;
      frame.addEventListener('load', () => resolve(frame), { once: true });
      frame.src = src;
      document.body.append(frame);
    });
    const waitFor = async (condition, description, timeout = 240000) => {
      const deadline = performance.now() + timeout;
      while (!condition()) {
        if (performance.now() >= deadline) throw new Error(`Timed out: ${description}`);
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    };
    const runRSAExchange = async (bits) => {
      const algorithm = `RSA-OAEP-${bits}`;
      const [frameA, frameB] = await Promise.all([
        loadFrame(new URL('../index.html', location.href).href),
        loadFrame(new URL('../index.html', location.href).href)
      ]);
      try {
        const a = frameA.contentWindow;
        const b = frameB.contentWindow;
        for (const w of [a, b]) {
          w.eval('entropyCollector.stop()');
          w.document.getElementById('classicalSelect').value = algorithm;
          if (bits === 4096) {
            w.document.getElementById('pqSelect').value = 'ML-KEM-768';
            w.document.getElementById('kdfSelect').value = 'HKDF-SHA-512';
          } else if (bits === 8192) {
            w.document.getElementById('kdfSelect').value = 'BLAKE3';
          }
          w.startExchange();
        }
        await waitFor(() => [a, b].every((w) => w.document.getElementById('myPublicBundleOut').value),
          `${algorithm} key generation`);
        for (const [w, peer] of [[a, b], [b, a]]) {
          const bundle = w.decodePublicBundleInput(peer.document.getElementById('myPublicBundleOut').value);
          assert(bundle.classicalPublicKey.length === bits / 8, `${algorithm} public key length`);
          w.document.getElementById('peerPublicBundleIn').value = peer.document.getElementById('myPublicBundleOut').value;
          w.processPeerBundle();
          await w.generateSecret();
          assert(w.eval('appState.ciphertextReady'), `${algorithm} transport generation`);
        }
        for (const [w, peer] of [[a, b], [b, a]]) {
          w.lockCiphertext();
          w.document.getElementById('peerCiphertextIn').value = peer.document.getElementById('myCiphertextOut').value;
          w.processPeerCiphertext();
        }
        await waitFor(() => [a, b].every((w) => w.document.getElementById('finalPasswordOut').value),
          `${algorithm} secret derivation`);
        assert(a.document.getElementById('finalPasswordOut').value === b.document.getElementById('finalPasswordOut').value &&
          a.document.getElementById('sasFingerprint').textContent === b.document.getElementById('sasFingerprint').textContent,
        `${algorithm} peers derived different outputs`);
        const aApi = a.eval('CryptoAPI');
        const ciphertext = aApi.decodeBase64(b.document.getElementById('myCiphertextOut').value);
        const pqSize = aApi.PostQuantumKEM.getConstants(a.getFormatOptions().pq).ciphertextSize;
        assert(ciphertext.length === pqSize + bits / 8, `${algorithm} ciphertext length`);
        const rsaCiphertext = ciphertext.slice(pqSize);
        const privateKey = a.eval('appState.keys.classical.sk');
        assert(!privateKey.extractable, `${algorithm} private key is exportable`);
        rsaCiphertext[0] ^= 1;
        let rejected = false;
        try { await aApi.RSAOAEP.decrypt(privateKey, rsaCiphertext, algorithm); }
        catch (error) { rejected = error.name === 'OperationError'; }
        assert(rejected, `${algorithm} accepted a modified ciphertext`);
      } finally {
        frameA.remove();
        frameB.remove();
      }
    };
    for (const bits of [3072, 4096, 8192]) {
      if (run(`rsa-${bits}`)) await runRSAExchange(bits);
    }

    if (run('rsa-lifecycle')) {
    const frame = await loadFrame(new URL('../index.html', location.href).href);
    try {
      const w = frame.contentWindow;
      const rsa = w.eval('CryptoAPI').RSAOAEP;
      assert(!w.eval('CryptoAPI').ClassicalKeyExchange.isSupported('RSA-OAEP-2048'),
        'RSA key sizes below 3072 bits were accepted');
      const originalKeygen = rsa.keygen;
      const pending = [];
      rsa.keygen = () => new Promise((resolve) => pending.push(resolve));
      const complete = (index, byte) => pending[index]({
        publicKey: new w.Uint8Array(384).fill(byte), secretKey: {}, algorithm: 'RSA-OAEP-3072'
      });
      try {
        w.eval('entropyCollector.stop()');
        w.document.getElementById('classicalSelect').value = 'RSA-OAEP-3072';
        w.startExchange();
        w.eval('entropyPool.absorb(new Uint8Array([1]))');
        await waitFor(() => w.eval('rsaKeygenPending'), 'entropy-triggered RSA regeneration', 5000);
        w.initMyKeys(true);
        w.initMyKeys(true);
        assert(pending.length === 1, 'Parallel RSA key generations were started');
        complete(0, 0x80);
        await waitFor(() => pending.length === 2, 'queued RSA regeneration', 5000);
        const firstBundle = w.document.getElementById('myPublicBundleOut').value;
        assert(firstBundle, 'First RSA result was not made available');
        w.lockPublicKey();
        w.resetFromStep(1);
        complete(1, 0x81);
        await waitFor(() => pending.length === 3, 'RSA regeneration after reset', 5000);
        assert(!w.document.getElementById('myPublicBundleOut').value, 'Stale RSA result survived reset');
        complete(2, 0x82);
        await waitFor(() => !!w.document.getElementById('myPublicBundleOut').value, 'fresh RSA result', 5000);
        const fresh = w.decodePublicBundleInput(w.document.getElementById('myPublicBundleOut').value);
        assert(fresh.classicalPublicKey[0] === 0x82, 'Stale RSA result replaced the current key');
        w.lockPublicKey();
      } finally {
        rsa.keygen = originalKeygen;
      }
    } finally { frame.remove(); }
    }

    if (run('platform')) {
    const originalEncode = app.base64EncodeBytes;
    const originalDecode = app.base64DecodeBytes;
    const originalRandom = app.getSecureRandomValues;
    let encodeCalls = 0;
    let decodeCalls = 0;
    const randomSizes = [];
    try {
      app.base64EncodeBytes = (bytes) => { encodeCalls++; return originalEncode(bytes); };
      app.base64DecodeBytes = (text) => { decodeCalls++; return originalDecode(text); };
      const bytes = app.Uint8Array.from([0, 127, 128, 255]);
      assert(api.encodeBase64(bytes) === 'AH+A/w==' &&
        same(api.decodeBase64('AH+A/w=='), bytes) &&
        api.encodeBase64(new app.Uint8Array()) === '' &&
        api.decodeBase64('').length === 0 && encodeCalls === 2 && decodeCalls === 2,
      'Base64 operations did not use the replacement providers');
      let invalidBase64 = false;
      try { api.decodeBase64('%'); } catch (error) { invalidBase64 = error.name === 'InvalidCharacterError'; }
      assert(invalidBase64, 'Invalid Base64 did not report the browser error');

      app.getSecureRandomValues = (buffer) => {
        randomSizes.push(buffer.length);
        return originalRandom(buffer);
      };
      const randomBytes = new app.Uint8Array(4);
      assert(api.getSecureRandomValues(randomBytes) === randomBytes, 'Random provider did not return its input');
      const pool = new api.EntropyPool();
      pool.reset();
      api.generateSeed('provider-test', 16, pool);
      app.refreshOptionsPreview();
      assert(randomSizes.join(',') === '4,64,64,32,32',
        'The application or entropy operations bypassed the random provider');
      const failure = new Error('random provider failed');
      app.getSecureRandomValues = () => { throw failure; };
      let reported = false;
      try { api.getSecureRandomValues(randomBytes); } catch (error) { reported = error === failure; }
      assert(reported, 'Random provider failure was not propagated');
    } finally {
      app.base64EncodeBytes = originalEncode;
      app.base64DecodeBytes = originalDecode;
      app.getSecureRandomValues = originalRandom;
    }
    }

    if (run('defaults')) {
    const fields = ['classicalSelect', 'pqSelect', 'kdfSelect', 'alphabetSelect', 'maxLength'];
    const values = () => fields.map((id) => app.document.getElementById(id).value);
    assert(values().join('|') === 'X448|ML-KEM-1024|HKDF-SHA3-512|ascii94|64', 'Incorrect defaults');
    }

    if (run('hkdf')) {
    const ikm = new app.Uint8Array(32).fill(0x0b);
    const salt = new app.Uint8Array(64).fill(0x07);
    const label = 'PQ-Secret-Exchange v2 sas';
    const extracted = api.KeyDerivation.extract('HKDF-SHA-512', ikm, salt);
    const actual = api.KeyDerivation.expand('HKDF-SHA-512', extracted, label, 32);
    const webKey = await app.crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const expected = new app.Uint8Array(await app.crypto.subtle.deriveBits({
      name: 'HKDF', hash: 'SHA-512', salt, info: new app.TextEncoder().encode(label)
    }, webKey, 256));
    assert(same(actual, expected), 'HKDF-SHA-512 differs from Web Crypto');
    const sha3Digest = api.sha3_512(ikm);
    const sha3Key = api.KeyDerivation.extract('HKDF-SHA3-512', ikm, salt);
    const sha3Output = api.KeyDerivation.expand('HKDF-SHA3-512', sha3Key, label, 32);
    const originalSha512 = app.getSha512;
    const originalSha3_512 = app.getSha3_512;
    const counts = { sha512: 0, sha3Direct: 0, sha3Streaming: 0 };
    const replacement = (hash, direct, streaming) => {
      const adapted = (data) => { counts[direct]++; return hash(data); };
      adapted.outputLen = hash.outputLen;
      adapted.blockLen = hash.blockLen;
      adapted.create = () => { counts[streaming]++; return hash.create(); };
      return adapted;
    };
    const replacementSha512 = replacement(originalSha512(), 'sha512', 'sha512');
    const replacementSha3 = replacement(originalSha3_512(), 'sha3Direct', 'sha3Streaming');
    try {
      app.getSha512 = () => replacementSha512;
      app.getSha3_512 = () => replacementSha3;
      const replacedSha512Key = api.KeyDerivation.extract('HKDF-SHA-512', ikm, salt);
      const replacedSha3Key = api.KeyDerivation.extract('HKDF-SHA3-512', ikm, salt);
      assert(same(replacedSha512Key, extracted) && same(replacedSha3Key, sha3Key) &&
        counts.sha512 > 0 && counts.sha3Streaming > 0,
      'HKDF extraction did not use the replacement hash providers');
      counts.sha512 = 0;
      counts.sha3Streaming = 0;
      assert(same(api.KeyDerivation.expand('HKDF-SHA-512', replacedSha512Key, label, 32), actual) &&
        same(api.KeyDerivation.expand('HKDF-SHA3-512', replacedSha3Key, label, 32), sha3Output) &&
        same(api.sha3_512(ikm), sha3Digest) &&
        counts.sha512 > 0 && counts.sha3Direct > 0 && counts.sha3Streaming > 0,
      'Replacing hash providers did not affect both direct hashing and HKDF');
    } finally {
      app.getSha512 = originalSha512;
      app.getSha3_512 = originalSha3_512;
    }
    }

    if (run('output-limits')) {
    for (const [mapping, alphabet] of Object.entries(alphabets)) {
      const max = app.getMaximumCharacterCount(mapping, 'HKDF-SHA3-512');
      const range = 1n << (16320n * 8n);
      assert(BigInt(alphabet.length) ** BigInt(max) <= range &&
        BigInt(alphabet.length) ** BigInt(max + 1) > range, `Incorrect ${mapping} bound`);
      assert(app.getMaximumCharacterCount(mapping, 'BLAKE3') === null, 'Unexpected BLAKE3 bound');
      const output = api.sampleSharedSecret('HKDF-SHA3-512', new app.Uint8Array(64), alphabet, 64);
      assert(output.length === 64 && [...output].every((char) => alphabet.includes(char)), `Invalid ${mapping} output`);
    }
    const hexLimit = app.getMaximumCharacterCount('hex', 'HKDF-SHA3-512');
    assert(api.sampleSharedSecret('HKDF-SHA3-512', new app.Uint8Array(64), alphabets.hex, hexLimit).length === hexLimit,
      'HKDF maximum output could not be generated');
    let overLimit = false;
    try { api.sampleSharedSecret('HKDF-SHA3-512', new app.Uint8Array(64), alphabets.hex, hexLimit + 1); }
    catch (error) { overLimit = error.message === 'KDF output limit exceeded'; }
    assert(overLimit, 'Output beyond the HKDF limit was accepted');
    }

    if (run('retries')) {
    const originalExpand = app.NobleHashes.expand;
    try {
      let calls = 0;
      app.NobleHashes.expand = (_hash, _key, _info, length) =>
        new app.Uint8Array(length).fill(calls++ === 0 ? 255 : 3);
      assert(api.sampleSharedSecret('HKDF-SHA-512', new app.Uint8Array(64), '0123456789', 1) === '3' &&
        calls === 2, 'Rejected candidate was not retried');
      calls = 0;
      app.NobleHashes.expand = (_hash, _key, _info, length) => {
        calls++;
        return new app.Uint8Array(length).fill(255);
      };
      let exhausted = false;
      try { api.sampleSharedSecret('HKDF-SHA-512', new app.Uint8Array(64), '0123456789', 1); }
      catch (error) { exhausted = error.code === 'OUTPUT_SAMPLING_EXHAUSTED'; }
      assert(exhausted && calls === 128, 'Retry exhaustion was not reported');
    } finally {
      app.NobleHashes.expand = originalExpand;
    }
    }

    if (run('matrix')) {
    const pool = new api.EntropyPool();
    let combinations = 0;
    for (const classical of ['X25519', 'X448', 'P-384', 'P-521']) {
      for (const pq of ['ML-KEM-768', 'ML-KEM-1024']) {
        for (const kdf of ['HKDF-SHA-512', 'HKDF-SHA3-512', 'BLAKE3']) {
          const options = { classical, pq, kdf, mapping: 'ascii94', length: 64 };
          const alicePq = api.PostQuantumKEM.keygen(pool, pq);
          const bobPq = api.PostQuantumKEM.keygen(pool, pq);
          const aliceClassical = api.ClassicalECDH.keygen(pool, classical);
          const bobClassical = api.ClassicalECDH.keygen(pool, classical);
          const header = app.getBundleHeader(options);
          const bundleA = api.concatBytes(header, alicePq.publicKey, aliceClassical.publicKey, new app.Uint8Array(32));
          const bundleB = api.concatBytes(header, bobPq.publicKey, bobClassical.publicKey, new app.Uint8Array(32));
          const toAlice = api.PostQuantumKEM.encapsulate(alicePq.publicKey, pool, pq);
          const toBob = api.PostQuantumKEM.encapsulate(bobPq.publicKey, pool, pq);
          const common = { classical, pq, kdf, alphabet: alphabets.ascii94, length: 64,
            publicBundleA: bundleA, publicBundleB: bundleB,
            ciphertextA: toAlice.ciphertext, ciphertextB: toBob.ciphertext };
          const alice = await api.deriveHybridSecrets({ ...common,
            pqSharedSecretA: api.PostQuantumKEM.decapsulate(toAlice.ciphertext, alicePq.secretKey, pq).sharedSecret,
            pqSharedSecretB: toBob.sharedSecret,
            classicalSharedSecret: api.ClassicalECDH.computeSharedSecret(aliceClassical.secretKey, bobClassical.publicKey, classical).sharedSecret });
          if (combinations === 0) {
            const changedCiphertext = toBob.ciphertext.slice();
            changedCiphertext[0] ^= 1;
            const changed = await api.deriveHybridSecrets({ ...common, ciphertextB: changedCiphertext,
              pqSharedSecretA: api.PostQuantumKEM.decapsulate(toAlice.ciphertext, alicePq.secretKey, pq).sharedSecret,
              pqSharedSecretB: toBob.sharedSecret,
              classicalSharedSecret: api.ClassicalECDH.computeSharedSecret(aliceClassical.secretKey, bobClassical.publicKey, classical).sharedSecret });
            assert(changed.secret !== alice.secret && !same(changed.sasMaterial, alice.sasMaterial),
              'Transcript change did not affect both outputs');
          }
          const bob = await api.deriveHybridSecrets({ ...common,
            pqSharedSecretA: toAlice.sharedSecret,
            pqSharedSecretB: api.PostQuantumKEM.decapsulate(toBob.ciphertext, bobPq.secretKey, pq).sharedSecret,
            classicalSharedSecret: api.ClassicalECDH.computeSharedSecret(bobClassical.secretKey, aliceClassical.publicKey, classical).sharedSecret });
          assert(alice.secret === bob.secret && alice.secret.length === 64 && same(alice.sasMaterial, bob.sasMaterial),
            `Exchange failed: ${classical}, ${pq}, ${kdf}`);
          combinations++;
        }
      }
    }
    assert(combinations === 24, 'Missing algorithm combinations');
    }
    if (run('long-output')) {
    for (const kdf of ['HKDF-SHA-512', 'HKDF-SHA3-512', 'BLAKE3']) {
      const output = api.sampleSharedSecret(kdf, new app.Uint8Array(64), alphabets.ascii94, 3000);
      assert(output.length === 3000 && [...output].every((char) => alphabets.ascii94.includes(char)),
        `${kdf} did not produce 3000 valid characters`);
    }
    }

    if (run('links')) {
    const options = app.getFormatOptions();
    const url = new URL(app.getOptionsLink(options));
    assert(['classical', 'pq', 'kdf', 'mapping', 'length'].every((name) => url.searchParams.has(name)),
      'Configuration link omitted an option');
    const complete = await loadFrame(url.href);
    try {
      const w = complete.contentWindow;
      assert(w.eval('appState.completed.has(0)') && w.document.getElementById('optionsFields').disabled &&
        w.getFormatOptions().kdf === options.kdf, 'Complete configuration link was not locked and started');
    } finally { complete.remove(); }
    const partialUrl = new URL('../index.html?classical=P-384', location.href);
    const partial = await loadFrame(partialUrl.href);
    try {
      const w = partial.contentWindow;
      assert(!w.eval('appState.completed.has(0)') && w.getFormatOptions().classical === 'P-384',
        'Partial link did not preserve manual start');
    } finally { partial.remove(); }
    const invalidUrl = new URL('../index.html?kdf=invalid', location.href);
    const invalidLink = await loadFrame(invalidUrl.href);
    try {
      const w = invalidLink.contentWindow;
      assert(w.document.getElementById('options-hint').textContent === w.t('invalidOptionsLink') &&
        !w.eval('appState.completed.has(0)'), 'Invalid configuration link was accepted');
    } finally { invalidLink.remove(); }
    }

    if (run('two-party')) {
    const [frameA, frameB] = await Promise.all([
      loadFrame(new URL('../index.html', location.href).href),
      loadFrame(new URL('../index.html', location.href).href)
    ]);
    try {
      const a = frameA.contentWindow;
      const b = frameB.contentWindow;
      for (const w of [a, b]) {
        for (const [id, value] of Object.entries({
          classicalSelect: 'P-521', pqSelect: 'ML-KEM-768', kdfSelect: 'BLAKE3',
          alphabetSelect: 'base58', maxLength: '3000'
        })) w.document.getElementById(id).value = value;
        w.startExchange();
      }
      for (const [w, peer] of [[a, b], [b, a]]) {
        w.document.getElementById('peerPublicBundleIn').value = peer.document.getElementById('myPublicBundleOut').value;
        w.processPeerBundle();
        await w.generateSecret();
      }
      for (const [w, peer] of [[a, b], [b, a]]) {
        w.lockCiphertext();
        w.document.getElementById('peerCiphertextIn').value = peer.document.getElementById('myCiphertextOut').value;
        w.processPeerCiphertext();
      }
      for (let i = 0; i < 100 && !a.document.getElementById('finalPasswordOut').value; i++) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      const secret = a.document.getElementById('finalPasswordOut').value;
      assert(secret.length === 3000 && secret === b.document.getElementById('finalPasswordOut').value &&
        a.document.getElementById('sasFingerprint').textContent === b.document.getElementById('sasFingerprint').textContent,
      'Two-party UI exchange did not produce matching 3000-character outputs');
    } finally { frameA.remove(); frameB.remove(); }
    }

    if (run('mismatch')) {
    app.startExchange();
    const bundle = app.document.getElementById('myPublicBundleOut').value;
    const invalid = api.decodeBase64(bundle);
    invalid[4] ^= 1;
    const field = app.document.getElementById('peerPublicBundleIn');
    field.value = api.encodeBase64(invalid);
    app.processPeerBundle();
    assert(!field.readOnly && app.document.getElementById('step3-hint-box').textContent === app.t('configurationMismatch'),
      'Mismatched configuration was not rejected');
    }
    result.dataset.status = 'passed';
    result.textContent = `Passed: ${selection.description}.`;
  } catch (error) {
    console.error(error);
    result.dataset.status = 'failed';
    result.textContent = `Failed: ${error.message}`;
  }
});
