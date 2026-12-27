const NOTICE_TEST_CONTEXTS = {
  localLinkNotice: 'file:',
  sharingFailed: 'web',
  hintShareBundle: 'web',
  ownBundleShared: 'web',
  hintShareCiphertext: 'web',
  ownCiphertextShared: 'web',
  hintShareOptions: 'web',
  optionsLinkShared: 'web',
};
const NOTICE_TEST_DIAGNOSTIC = 'Notice test: cryptographic operation failed.';

function assertNoticeTest(condition, message) {
  if (!condition) throw new Error(message);
}

async function waitForNoticeTest(condition, description) {
  const deadline = performance.now() + 5000;
  while (!condition()) {
    if (performance.now() >= deadline) throw new Error(`Timed out: ${description}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function createNoticeTestContext(app) {
  const restores = [];
  const field = (id) => app.document.getElementById(id);
  const patch = (object, name, value) => {
    const descriptor = Object.getOwnPropertyDescriptor(object, name);
    Object.defineProperty(object, name, { configurable: true, writable: true, value });
    restores.push(() => {
      if (descriptor) Object.defineProperty(object, name, descriptor);
      else delete object[name];
    });
  };
  const fail = () => { throw new Error(NOTICE_TEST_DIAGNOSTIC); };
  const input = (id, value) => {
    field(id).value = value;
    field(id).dispatchEvent(new app.Event('input', { bubbles: true }));
  };
  const start = async () => {
    field('startExchangeButton').click();
    await waitForNoticeTest(() => !!field('myPublicBundleOut').value, 'key generation');
  };
  const startWithoutKeys = () => {
    patch(app.eval('CryptoAPI').PostQuantumKEM, 'keygen', fail);
    field('startExchangeButton').click();
  };
  const prepareCiphertext = async () => {
    await start();
    input('peerPublicBundleIn', field('myPublicBundleOut').value);
    await app.generateSecret();
    assertNoticeTest(!!field('myCiphertextOut').value, 'Ciphertext preparation failed');
  };
  const failCiphertextRefresh = async () => {
    patch(app.eval('CryptoAPI').PostQuantumKEM, 'encapsulate', fail);
    await app.resetCiphertextStep();
  };
  const finish = async () => {
    await prepareCiphertext();
    input('peerCiphertextIn', field('myCiphertextOut').value);
    await waitForNoticeTest(() => !!field('finalPasswordOut').value, 'shared secret calculation');
    field('computeSharedSecretButton').click();
  };
  return {
    app, field, patch, fail, input, start, startWithoutKeys,
    prepareCiphertext, failCiphertextRefresh, finish,
    restore: () => restores.reverse().forEach((restore) => restore()),
  };
}

const NOTICE_TEST_SCENARIOS = {
  hintCopyOptions: async ({ app, patch }) => {
    patch(app.navigator, 'share', undefined);
    app.updateOptionsShareUI();
  },
  hintShareOptions: async ({ app, patch }) => {
    patch(app.navigator, 'canShare', () => true);
    patch(app.navigator, 'share', async () => {});
    app.updateOptionsShareUI();
  },
  optionsLinkCopied: async ({ app, field, patch }) => {
    patch(app.navigator, 'share', undefined);
    patch(app.navigator, 'clipboard', { writeText: async () => {} });
    await app.copyOptionsLink(field('copyOptionsLinkButton'));
  },
  optionsLinkShared: async ({ app, patch }) => {
    patch(app.navigator, 'canShare', () => true);
    patch(app.navigator, 'share', async () => {});
    await app.shareOptionsLink();
  },
  invalidFormatOptions: async ({ input }) => { input('maxLength', '0'); },
  invalidOptionsLink: async () => {},
  previewFailed: async ({ app, patch, fail }) => {
    patch(app.crypto, 'getRandomValues', fail);
    app.updateFormatOptions();
  },
  clipboardFailed: async (test, step) => {
    const { app, field, patch, fail, start, prepareCiphertext, finish } = test;
    patch(app.navigator, 'share', undefined);
    app.updateOptionsShareUI();
    patch(app.navigator, 'clipboard', { writeText: async () => fail() });
    if (step === 'step-0') {
      field('copyOptionsLinkButton').click();
    }
    else if (step === 'step-1') {
      await start();
      field('copyPublicBundleButton').click();
    } else if (step === 'step-2') {
      await prepareCiphertext();
      field('copyCiphertextButton').click();
    } else {
      await finish();
      field('copyPasswordButton').click();
    }
  },
  clipboardReadFailed: async ({ app, field, patch, fail, start, prepareCiphertext }, step) => {
    patch(app.navigator, 'clipboard', { readText: async () => fail() });
    if (step === 'step-1') await start();
    else await prepareCiphertext();
    const button = field(step === 'step-1' ? 'pastePeerBundleButton' : 'pastePeerCiphertextButton');
    assertNoticeTest(!button.disabled, 'Paste action remained disabled for an editable partner input');
    button.click();
    return { reason: `Error: ${NOTICE_TEST_DIAGNOSTIC}` };
  },
  optionsChanged: async ({ app, field, patch, input }) => {
    patch(app.navigator, 'share', undefined);
    app.updateOptionsShareUI();
    patch(app.navigator, 'clipboard', { writeText: async () => { input('maxLength', '8'); } });
    field('copyOptionsLinkButton').click();
  },
  sharingFailed: async ({ app, field, patch, fail, start, prepareCiphertext, finish }, step) => {
    assertNoticeTest(app.isSecureContext, 'Sharing tests require HTTPS or localhost');
    patch(app.navigator, 'canShare', () => true);
    patch(app.navigator, 'share', async () => fail());
    app.updateOptionsShareUI();
    if (step === 'step-1') {
      await start();
      assertNoticeTest(!field('sharePublicBundleButton').disabled, 'Bundle share action remained disabled');
      field('sharePublicBundleButton').click();
    } else if (step === 'step-2') {
      await prepareCiphertext();
      assertNoticeTest(!field('shareCiphertextButton').disabled, 'Ciphertext share action remained disabled');
      field('shareCiphertextButton').click();
    } else if (step === 'step-3') {
      await finish();
      field('shareSASButton').click();
    } else {
      assertNoticeTest(!field('shareOptionsLinkButton').disabled, 'Share action remained disabled');
      field('shareOptionsLinkButton').click();
    }
    return { reason: `Error: ${NOTICE_TEST_DIAGNOSTIC}` };
  },
  localLinkNotice: async () => {},
  keyNotReady: async ({ app, startWithoutKeys }) => {
    startWithoutKeys();
    app.lockPublicKey();
  },
  peerKeyRequired: async ({ start, input }) => {
    await start();
    input('peerPublicBundleIn', '');
  },
  invalidBundleFormat: async ({ start, input }) => {
    await start();
    input('peerPublicBundleIn', '!invalid-base64!');
  },
  configurationMismatch: async ({ app, field, start, input }) => {
    await start();
    const bytes = app.eval('CryptoAPI').decodeBase64(field('myPublicBundleOut').value);
    bytes[4] ^= 1;
    input('peerPublicBundleIn', app.eval('CryptoAPI').encodeBase64(bytes));
  },
  ciphertextGenerationError: async (test, step) => {
    const { app, field, patch, fail, start, input, prepareCiphertext, failCiphertextRefresh } = test;
    if (step === 'step-1') {
      await start();
      input('peerPublicBundleIn', field('myPublicBundleOut').value);
      patch(app.eval('CryptoAPI').PostQuantumKEM, 'encapsulate', fail);
      await app.generateSecret();
    } else {
      await prepareCiphertext();
      await failCiphertextRefresh();
    }
  },
  copyEmpty: async (test, step) => {
    const { app, field, startWithoutKeys, prepareCiphertext, failCiphertextRefresh, finish } = test;
    if (step === 'step-1') {
      startWithoutKeys();
      await app.copyText('myPublicBundleOut', field('copyPublicBundleButton'));
    } else if (step === 'step-2') {
      await prepareCiphertext();
      await failCiphertextRefresh();
      await app.copyText('myCiphertextOut', field('copyCiphertextButton'));
    } else {
      await finish();
      app.clearElementById('finalPasswordOut');
      await app.copyText('finalPasswordOut', field('copyPasswordButton'));
    }
  },
  noticeUnexpected: async (test, step) => {
    const { app, field, patch, fail, input, startWithoutKeys, prepareCiphertext } = test;
    if (step === 'step-1') startWithoutKeys();
    else {
      await prepareCiphertext();
      patch(app.eval('CryptoAPI').PostQuantumKEM, 'decapsulate', fail);
      input('peerCiphertextIn', field('myCiphertextOut').value);
    }
    return { message: NOTICE_TEST_DIAGNOSTIC };
  },
  hintWaitKey: async ({ app, prepareCiphertext }) => {
    await prepareCiphertext();
    app.resetFromStep(3);
  },
  hintSendBundleValidated: async ({ app, patch, start }) => {
    patch(app.navigator, 'share', undefined);
    await start();
  },
  hintShareBundle: async ({ app, patch, start }) => {
    patch(app.navigator, 'share', async () => {});
    patch(app.navigator, 'canShare', () => true);
    await start();
  },
  ownBundleFixed: async ({ app, field, patch, start }) => {
    patch(app.navigator, 'clipboard', { writeText: async () => { throw new Error('Copy denied'); } });
    await start();
    await app.copyText('myPublicBundleOut', field('copyPublicBundleButton'));
  },
  ownBundleCopied: async ({ app, field, patch, start }) => {
    patch(app.navigator, 'clipboard', { writeText: async () => {} });
    await start();
    await app.copyText('myPublicBundleOut', field('copyPublicBundleButton'));
  },
  ownBundleShared: async ({ app, patch, start }) => {
    patch(app.navigator, 'share', async () => {});
    patch(app.navigator, 'canShare', () => true);
    await start();
    await app.sharePublicBundle();
  },
  peerBundleFormatValid: async ({ field, start, input }) => {
    await start();
    input('peerPublicBundleIn', field('myPublicBundleOut').value);
  },
  identicalPublicBundles: async ({ field, start, input }) => {
    await start();
    const bundle = field('myPublicBundleOut').value;
    input('peerPublicBundleIn', `  ${bundle.slice(0, 40)}\n${bundle.slice(40)}  `);
  },
  identicalCiphertexts: async ({ field, prepareCiphertext, input }) => {
    await prepareCiphertext();
    const ciphertext = field('myCiphertextOut').value;
    input('peerCiphertextIn', `  ${ciphertext.slice(0, 40)}\n${ciphertext.slice(40)}  `);
  },
  ciphertextNotReady: async ({ app, prepareCiphertext, failCiphertextRefresh }) => {
    await prepareCiphertext();
    await failCiphertextRefresh();
    app.lockCiphertext();
  },
  peerCiphertextRequired: async ({ prepareCiphertext, input }) => {
    await prepareCiphertext();
    input('peerCiphertextIn', '');
  },
  invalidCiphertextFormat: async ({ prepareCiphertext, input }) => {
    await prepareCiphertext();
    input('peerCiphertextIn', '!invalid-base64!');
  },
  outputSamplingFailed: async ({ app, field, patch, prepareCiphertext, input }) => {
    await prepareCiphertext();
    patch(app.NobleHashes, 'expand', (_hash, _key, _info, length) => new app.Uint8Array(length).fill(255));
    input('peerCiphertextIn', field('myCiphertextOut').value);
  },
  invalidCiphertextLength: async ({ app, prepareCiphertext, input }) => {
    await prepareCiphertext();
    const actual = 1550;
    input('peerCiphertextIn', app.btoa(String.fromCharCode(...new Uint8Array(actual))));
    return { actual, expected: 1568 };
  },
  hintWaitCiphertext: async ({ app, finish }) => {
    await finish();
    app.resetFromStep(5);
  },
  hintSendCiphertext: async ({ app, patch, prepareCiphertext }) => {
    patch(app.navigator, 'share', undefined);
    await prepareCiphertext();
  },
  hintShareCiphertext: async ({ app, patch, prepareCiphertext }) => {
    patch(app.navigator, 'share', async () => {});
    patch(app.navigator, 'canShare', () => true);
    await prepareCiphertext();
  },
  ownCiphertextCopied: async ({ app, field, patch, prepareCiphertext }) => {
    patch(app.navigator, 'clipboard', { writeText: async () => {} });
    await prepareCiphertext();
    await app.copyText('myCiphertextOut', field('copyCiphertextButton'));
  },
  ownCiphertextShared: async ({ app, patch, prepareCiphertext }) => {
    patch(app.navigator, 'share', async () => {});
    patch(app.navigator, 'canShare', () => true);
    await prepareCiphertext();
    await app.shareCiphertext();
  },
  peerCiphertextFormatValid: async ({ field, input, prepareCiphertext, failCiphertextRefresh }) => {
    await prepareCiphertext();
    const ciphertext = field('myCiphertextOut').value;
    await failCiphertextRefresh();
    input('peerCiphertextIn', ciphertext);
  },
  sasNotice: async ({ app, field, finish }) => {
    await finish();
    app.setExplanationsVisible(true);
    assertNoticeTest(/^[a-z]{4}-[a-z]{4}$/.test(field('sasFingerprint').textContent),
      'Successful exchange did not produce a verification fingerprint');
  },
  sasNotReady: async ({ app, field }) => {
    await app.copySAS(field('copySASButton'));
  },
};

async function expectApplicationNotice(app, key, stepId, definition, params = {}) {
  const step = app.document.getElementById(stepId);
  if (step.dataset.expanded !== 'true') step.querySelector('.step-header').click();
  let message;
  await waitForNoticeTest(() => {
    message = step.querySelector(`[data-notice-key="${key}"]`);
    return message && !message.hidden && !message.closest('.notice').hidden;
  }, `${key} in ${stepId}`);
  const box = message.closest('.notice');
  assertNoticeTest(!box.open, `${key}: box is not initially collapsed`);
  for (const lang of Object.keys(app.eval('translations'))) {
    const selector = app.document.getElementById('languageSelect');
    selector.value = lang;
    selector.dispatchEvent(new app.Event('change', { bubbles: true }));
    const summary = box.querySelector('summary');
    assertNoticeTest(summary.checkVisibility() && box.classList.contains(definition.kind) &&
      message.dataset.notice === definition.kind, `${key}: wrong category or invisible summary (${lang})`);
    const icon = summary.querySelector('.notice-icon');
    assertNoticeTest(icon?.dataset.noticeKind === definition.kind && icon.getAttribute('aria-hidden') === 'true' &&
      icon.children.length > 0, `${key}: wrong or missing category icon (${lang})`);
    assertNoticeTest(box.querySelector('.notice-short').textContent === app.t(`${key}Short`, params),
      `${key}: wrong short text (${lang})`);
    assertNoticeTest(box.querySelector('.notice-heading').textContent ===
      app.t(`notice${definition.kind[0].toUpperCase()}${definition.kind.slice(1)}One`),
      `${key}: wrong category label (${lang})`);
    summary.click();
    const details = key === 'sasNotice' ? message.querySelector('[data-i18n="sasNotice"]') : message;
    const expected = app.document.createElement('div');
    expected.innerHTML = app.t(key, params);
    const normalize = (text) => text.replace(/\s+/g, ' ').trim();
    assertNoticeTest(box.open && details.checkVisibility() &&
      normalize(details.textContent) === normalize(expected.textContent),
      `${key}: missing, stale, or invisible details (${lang})`);
    summary.click();
    assertNoticeTest(!box.open && summary.checkVisibility(), `${key}: collapse failed (${lang})`);
  }
}

function loadNoticeTestApplication(frame, key) {
  const url = new URL('../index.html', location.href);
  if (key === 'invalidOptionsLink') url.searchParams.set('mapping', 'unsupported-test-mapping');
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      frame.removeEventListener('load', loaded);
      reject(new Error('Application loading timed out'));
    }, 10000);
    function loaded() {
      clearTimeout(timeout);
      try {
        const app = frame.contentWindow;
        assertNoticeTest(typeof app.startExchange === 'function', 'Application scripts did not initialize');
        assertNoticeTest(JSON.stringify(app.eval('NOTICE_DEFINITIONS')) === JSON.stringify(NOTICE_DEFINITIONS),
          'Application and tests use different notice registries');
        resolve(app);
      } catch (error) {
        reject(error);
      }
    }
    frame.addEventListener('load', loaded, { once: true });
    frame.src = url.href;
  });
}

async function runNoticeIntegrationTests() {
  const button = document.getElementById('runTests');
  const result = document.getElementById('result');
  const list = document.getElementById('cases');
  const frame = document.getElementById('application');
  button.disabled = true;
  result.textContent = 'Running notice integration tests...';
  delete result.dataset.status;
  list.replaceChildren();
  let passed = 0;
  let failed = 0;
  let otherContext = 0;
  try {
    const selection = createTestSelection({
      configuration: 'configuration and preview notices',
      bundle: 'public bundle exchange notices',
      ciphertext: 'encrypted partial secret notices',
      completion: 'result and verification notices',
    });
    const categoriesByStep = {
      'step-0': 'configuration',
      'step-1': 'bundle',
      'step-2': 'ciphertext',
      'step-3': 'completion',
    };
    validateNoticeDefinitions();
    assertNoticeTest(['http:', 'https:', 'file:'].includes(location.protocol), 'Unsupported test URL');
    for (const key of Object.keys(NOTICE_DEFINITIONS)) {
      assertNoticeTest(Object.hasOwn(NOTICE_TEST_SCENARIOS, key), `No application scenario for registered notice: ${key}`);
    }
    for (const key of Object.keys(NOTICE_TEST_SCENARIOS)) getNoticeDefinition(key);
    for (const [key, definition] of Object.entries(NOTICE_DEFINITIONS)) {
      for (const step of definition.steps) {
        assertNoticeTest(Object.hasOwn(categoriesByStep, step), `No test category for notice step: ${step}`);
        if (!selection.has(categoriesByStep[step])) continue;
        const row = document.createElement('li');
        row.dataset.noticeKey = key;
        row.dataset.noticeStep = step;
        row.textContent = `${step} / ${key}: running`;
        list.append(row);
        const context = NOTICE_TEST_CONTEXTS[key];
        if (context && (context === 'file:') !== (location.protocol === 'file:')) {
          row.dataset.status = 'other-context';
          row.textContent = `${step} / ${key}: requires ${context === 'file:' ? 'file://' : 'HTTPS or localhost'}`;
          otherContext++;
          continue;
        }
        let test;
        try {
          const app = await loadNoticeTestApplication(frame, key);
          test = createNoticeTestContext(app);
          const params = await NOTICE_TEST_SCENARIOS[key](test, step);
          await expectApplicationNotice(app, key, step, definition, params);
          row.dataset.status = 'passed';
          row.textContent = `${step} / ${key}: passed (all languages)`;
          passed++;
        } catch (error) {
          failed++;
          row.dataset.status = 'failed';
          row.textContent = `${step} / ${key}: failed - ${error.message}`;
          console.error(`Notice integration test failed: ${step} / ${key}`, error);
        } finally {
          test?.restore();
        }
      }
    }
    result.dataset.status = failed ? 'failed' : 'passed';
    result.textContent = `Notice integration tests ${failed ? 'failed' : 'passed'} (${selection.description}): ${passed} passed, ${failed} failed, ${otherContext} require the other URL context. Run both contexts for complete coverage.`;
  } catch (error) {
    result.dataset.status = 'failed';
    result.textContent = `Notice integration tests failed: ${error.message}`;
    console.error('Notice integration tests failed', error);
  } finally {
    button.disabled = false;
  }
}

document.getElementById('runTests').addEventListener('click', runNoticeIntegrationTests);
runNoticeIntegrationTests();
