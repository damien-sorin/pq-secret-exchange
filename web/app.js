/**
 * PQ-KEM Key Exchange - Application Logic
 * 
 * This file contains all business logic and UI handlers
 * Uses the crypto-agile API layer (CryptoAPI) for cryptographic operations
 */

// ============================================================================
// 1. APPLICATION STATE
// ============================================================================

// Internal phases are grouped into four visible steps.
const STEPS = [0, 1, 2, 3, 4, 5].map((id) => ({ id }));

// Global app state
const appState = {
  currentStep: 0,
  hints: new Map(), // step -> hint text
  completed: new Set(), // step -> completed
  
  // Key material
  keys: {
    pq: { pk: null, sk: null },
    classical: { pk: null, sk: null },
    nonce: null,
    publicBundle: null,
  },
  
  // Peer information
  peer: {
    bundle: null,
    pqPk: null,
    classicalPk: null,
    nonce: null,
  },
  
  // Shared secrets
  secrets: {
    pq: null,
    pqFromPeer: null,
    classical: null,
    final: null,
    rawPassword: null,
    sasMaterial: null,
  },
  ciphertextReady: false,
  generationEventCounts: {
    publicBundle: 0,
    ciphertext: 0,
  },
  
  // UI state
  locks: {
    optionsLocked: false,
    publicKeyLocked: false,
    ciphertextLocked: false,
  }
};

// Entropy pool for all randomness
const entropyPool = new CryptoAPI.EntropyPool();
const localizedErrors = new Map();
const hintTimers = new Map();
const copyFeedbackTimers = new WeakMap();
const pasteAttempts = new Map();
let resetGeneration = 0;
let rsaKeygenInFlight = false;
let rsaKeygenPending = false;
let ciphertextGenerationAttempt = 0;
let peerBundleAttempt = 0;
let validatedPeerBundleValue = null;
let peerBundleGenerating = false;
let peerCiphertextAttempt = 0;
let validatedPeerCiphertextValue = null;
let peerCiphertextComputing = false;
let optionsShareAttempt = 0;
const publicBundleSharing = { attempt: 0, failed: false };
const ciphertextSharing = { attempt: 0, failed: false };
const sasSharing = { attempt: 0, failed: false };
const attemptedTransfers = new Set();
let bundleTransferAttempt = 0;
let bundleTransfer = null;
let ciphertextTransferAttempt = 0;
let ciphertextTransfer = null;
let optionsSharingFailed = false;
let optionsTransfer = null;
let secretVisible = false;
let preparedShareFrame = null;
let activeShareFrame = null;
let useIsolatedSharing = false;
let initialOptions;

// ============================================================================
// 2. STEP MANAGEMENT
// ============================================================================

const HINT_FIELDS = {
  hintWaitKey: ['peerPublicBundleIn'],
  peerBundleFormatValid: ['peerPublicBundleIn'],
  hintWaitCiphertext: ['peerCiphertextIn'],
  peerCiphertextFormatValid: ['peerCiphertextIn'],
};

function setExplanationsVisible(visible) {
  getElement('show-explanations').checked = visible;
  document.querySelectorAll('.step-explanation').forEach((el) => {
    el.hidden = !visible;
  });
  updateOptionsShareUI();
}

function setLanguage(selectedLanguage) {
  if (!Object.hasOwn(translations, selectedLanguage)) {
    throw new Error(`Unsupported language: ${selectedLanguage}`);
  }
  language = selectedLanguage;
  document.documentElement.lang = language;
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    el.placeholder = t(el.dataset.i18nPlaceholder);
  });
  document.querySelectorAll('[data-i18n-aria-label]').forEach((el) => {
    el.setAttribute('aria-label', t(el.dataset.i18nAriaLabel));
  });
  document.querySelectorAll('[data-i18n-title]').forEach((el) => {
    el.title = t(el.dataset.i18nTitle);
  });
  document.querySelectorAll('.field-heading label').forEach((label) => {
    label.title = label.querySelector('.field-label-text').textContent;
  });
  updateKeyStatusUI();
  updateCiphertextActionUI();
  updatePreviewStatus();
  updateEntropyUI();
  updateOutputCounts();
  updateFieldDescriptions();
  updateCharacterCountBounds();
  const pad = getElement('entropyPad');
  pad.textContent = pad.dataset.collected
    ? t('entropyCollected', { count: entropyPool.getEventCount() })
    : t('entropyPad');
  localizedErrors.forEach((error, id) => renderErrorBox(id));
  STEPS.forEach((step) => updateHintUI(step.id));
  refreshNotices();
  updateOptionsShareUI();
}

function updateHintUI(stepId) {
  const hintBox = getElement(`step${stepId}-info`);
  if (!hintBox) return;
  const hint = appState.hints.get(stepId);
  const text = hint ? t(hint) : '';
  if (hint) setNoticeKey(hintBox, hint);
  else delete hintBox.dataset.noticeKey;
  if (hintBox.innerHTML !== text) hintBox.innerHTML = text;
  setNoticeVisible(hintBox.id, !!hint, HINT_FIELDS[hint] || []);
}

function clearStepHint(stepId) {
  const timer = hintTimers.get(stepId);
  if (timer) {
    clearTimeout(timer.id);
    hintTimers.delete(stepId);
    timer.resolve(false);
  }
  appState.hints.delete(stepId);
  updateHintUI(stepId);
}

function showStepHint(stepId, hint, durationMs = null) {
  clearStepHint(stepId);
  appState.hints.set(stepId, hint);
  updateHintUI(stepId);
  if (durationMs === null) return;

  return new Promise((resolve) => {
    const id = setTimeout(() => {
      hintTimers.delete(stepId);
      appState.hints.delete(stepId);
      updateHintUI(stepId);
      resolve(true);
    }, durationMs);
    hintTimers.set(stepId, { id, resolve });
  });
}

function updateExchangeHint(stepId, hint) {
  if ((appState.hints.get(stepId) || null) === hint) return;
  if (hint) showStepHint(stepId, hint);
  else clearStepHint(stepId);
}

function updateExchangeHints() {
  updateExchangeHint(2, appState.keys.publicBundle
    ? attemptedTransfers.has('myPublicBundleOut') ? bundleTransfer?.key || 'ownBundleFixed'
      : getElement('sharePublicBundleButton').hidden ? 'hintSendBundleValidated' : 'hintShareBundle' : null);
  updateExchangeHint(3, appState.currentStep >= 1
    ? validatedPeerBundleValue !== null && validatedPeerBundleValue === getValue('peerPublicBundleIn')
      ? 'peerBundleFormatValid' : 'hintWaitKey'
    : null);
  updateExchangeHint(4, appState.ciphertextReady
    ? ciphertextTransfer?.key ||
      (getElement('shareCiphertextButton').hidden ? 'hintSendCiphertext' : 'hintShareCiphertext') : null);
  updateExchangeHint(5, appState.currentStep >= 3
    ? validatedPeerCiphertextValue !== null && validatedPeerCiphertextValue === getValue('peerCiphertextIn')
      ? 'peerCiphertextFormatValid' : 'hintWaitCiphertext'
    : null);
  const identicalBundle = validatedPeerBundleValue !== null &&
    validatedPeerBundleValue === getValue('peerPublicBundleIn') &&
    appState.keys.publicBundle && appState.peer.bundle &&
    comparePublicBytes(appState.keys.publicBundle, appState.peer.bundle) === 0;
  setNoticeVisible('peer-bundle-identical-warning', !!identicalBundle, ['peerPublicBundleIn']);
  const identicalCiphertext = validatedPeerCiphertextValue !== null &&
    validatedPeerCiphertextValue === getValue('peerCiphertextIn') && appState.ciphertextReady &&
    comparePublicBytes(
      CryptoAPI.decodeBase64(validatedPeerCiphertextValue.replace(/\s+/g, '')),
      CryptoAPI.decodeBase64(getValue('myCiphertextOut'))
    ) === 0;
  setNoticeVisible('peer-ciphertext-identical-warning', identicalCiphertext, ['peerCiphertextIn']);
}

function markTransferAttempt(fieldId) {
  if (fieldId === 'myPublicBundleOut') {
    if (!appState.locks.publicKeyLocked) lockPublicKey();
    attemptedTransfers.add(fieldId);
    updateExchangeHints();
    return ++bundleTransferAttempt;
  } else if (fieldId === 'myCiphertextOut') {
    if (!appState.locks.ciphertextLocked) lockCiphertext();
    updateExchangeHints();
    return ++ciphertextTransferAttempt;
  }
}

function markTransferSuccess(fieldId, text, action, attempt) {
  if (getOutputText(fieldId) !== text) return;
  if (fieldId === 'myPublicBundleOut') {
    if (!appState.locks.publicKeyLocked || !appState.keys.publicBundle ||
        (bundleTransfer && bundleTransfer.attempt > attempt)) return;
    bundleTransfer = { key: `ownBundle${action}`, attempt };
  } else if (fieldId === 'myCiphertextOut') {
    if (!appState.locks.ciphertextLocked || !appState.ciphertextReady ||
        (ciphertextTransfer && ciphertextTransfer.attempt > attempt)) return;
    ciphertextTransfer = { key: `ownCiphertext${action}`, attempt };
  } else return;
  updateExchangeHints();
}

/**
 * Toggle step expand/collapse WITHOUT changing state
 * @param {string} stepId - Step HTML ID (e.g. "step-1")
 */
function toggleStepExpand(stepId) {
  const el = document.getElementById(stepId);
  if (!el) return;
  
  const isExpanded = el.getAttribute('data-expanded') === 'true';
  el.setAttribute('data-expanded', isExpanded ? 'false' : 'true');
  const toggle = el.querySelector('.step-header[aria-expanded]');
  if (toggle) toggle.setAttribute('aria-expanded', String(!isExpanded));
  if (stepId === 'step-0' && !isExpanded) refreshOptionsPreview();
}

/**
 * Advance to a specific step with optional hint message
 * @param {number} stepId - Internal step ID (0-5)
 * @param {string} hint - Translation key for the hint
 */
function goToStep(stepId, hint) {
  const previousStep = document.querySelector('.step-item.active')?.id;
  appState.currentStep = stepId;
  if (hint) {
    showStepHint(stepId, hint);
  }
  updateStepUI();
  const activeStep = document.querySelector('.step-item.active');
  if (previousStep !== activeStep.id) {
    activeStep.querySelector('.step-header').focus({ preventScroll: true });
    activeStep.scrollIntoView({
      behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
      block: 'start',
    });
  }
}

/**
 * Update UI to reflect current step state
 */
function updateStepUI() {
  const previousStep = document.querySelector('.step-item.active')?.id;
  const hasPartnerBundle = getElement('peerPublicBundleIn').readOnly;
  const finished = appState.completed.has(5);
  const displayingResult = finished && appState.currentStep === 5;
  const visibleStep = displayingResult ? 3 : appState.currentStep === 0 ? 0
    : appState.currentStep > 3 || (appState.currentStep === 3 && hasPartnerBundle) ? 2 : 1;
  const completed = [appState.completed.has(0), visibleStep >= 2, displayingResult, displayingResult];
  [0, 1, 2, 3].forEach((id) => {
    const el = getElement(`step-${id}`);
    const isActive = visibleStep === id;
    const isCompleted = completed[id];
    el.dataset.phaseCompleted = String(isCompleted);
    el.classList.remove('active', 'completed');
    if (isActive) el.classList.add('active');
    if (isCompleted) el.classList.add('completed');
    el.setAttribute('data-expanded', isActive);
    const toggle = el.querySelector('.step-header[aria-expanded]');
    if (toggle) toggle.setAttribute('aria-expanded', String(isActive));
  });
  if (previousStep !== `step-${visibleStep}`) entropyCollector.reset();
  document.querySelectorAll('.step-controls[data-phase]').forEach((controls) => {
    const phase = Number(controls.dataset.phase);
    controls.disabled = phase > appState.currentStep ||
      (controls.closest('#step-2') && visibleStep < 2) ||
      (controls.closest('#step-3') && !displayingResult);
  });
  [2, 4, 5].forEach((phase) => {
    getElement(`step${phase}-content`).hidden = phase === 5 ? !displayingResult : phase > appState.currentStep;
  });
  updateCompletionUI();
  updateExchangeHints();
  STEPS.forEach((step) => updateHintUI(step.id));
  updatePeerBundleActionUI();
  updatePeerCiphertextActionUI();
  getElement('startExchangeButton').hidden = appState.completed.has(0);
  updatePreviewStatus();
  updateGenerationActivity();
}

async function resetCiphertextStep() {
  if (appState.currentStep < 3 || !getElement('peerPublicBundleIn').readOnly) return;
  resetGeneration++;
  peerBundleAttempt++;
  peerCiphertextAttempt++;
  resetStepContent(5);
  resetStepContent(4);
  clearCopyErrorsForPhase(3);
  appState.completed.delete(3);
  appState.locks.ciphertextLocked = false;
  appState.ciphertextReady = false;
  ciphertextTransfer = null;
  appState.secrets.pq = null;
  appState.secrets.classical = null;
  clearElementById('myCiphertextOut');
  appState.generationEventCounts.ciphertext = 0;
  hideErrorBox('ciphertext-hint-box');
  hideErrorBox('ciphertext-share-hint');
  updateCiphertextActionUI();
  goToStep(3);
  await regenerateCiphertext();
  if (appState.ciphertextReady && validatedPeerCiphertextValue === getValue('peerCiphertextIn')) {
    computeSharedSecret();
  }
}

/**
 * Reset from a specific step downwards (cascade reset)
 * Resets in reverse order: N, N-1, ..., fromStep
 * @param {number} fromStep - Step number to reset from
 */
function resetFromStep(fromStep) {
  if (fromStep === 0 && initialOptions.linkLocked) {
    console.warn('Cannot reset options supplied by a complete link');
    return;
  }
  if (fromStep > appState.currentStep) {
    console.warn(`Cannot reset future step ${fromStep}`);
    return;
  }
  console.log(`resetFromStep(${fromStep})`);
  resetStepRange(fromStep);

  const hints = { 0: '', 1: '', 2: '', 3: 'hintWaitKey', 4: '', 5: 'hintWaitCiphertext' };
  goToStep(fromStep, hints[fromStep]);
  
  if (fromStep === 0) {
    if (initialOptions.invalidLink) {
      clearElementById('secretPreview');
      showErrorBox('options-hint', localizedError('invalidOptionsLink'), ['alphabetSelect']);
      updatePreviewStatus();
    } else {
      updateFormatOptions();
    }
  }
  if (fromStep === 1) {
    initMyKeys();
  }
}

function resetStepRange(fromStep) {
  resetGeneration++;
  if (fromStep <= 3) peerBundleAttempt++;
  if (fromStep <= 3) peerBundleGenerating = false;
  peerCiphertextAttempt++;
  // Reset in reverse order (from last to current)
  for (let i = STEPS.length - 1; i >= fromStep; i--) {
    resetStepContent(i);
  }
}

function clearCopyErrorsForPhase(stepNum) {
  document.querySelectorAll(`[data-copy-error-phase="${stepNum}"]`).forEach((notice) => hideErrorBox(notice.id));
}

/**
 * Clear all state for a specific step
 * @param {number} stepNum - Step number
 */
function resetStepContent(stepNum) {
  console.log(`resetStepContent(${stepNum})`);
  
  appState.completed.delete(stepNum);
  clearStepHint(stepNum);
  clearCopyErrorsForPhase(stepNum);
  
  switch (stepNum) {
    case 0:
      appState.locks.optionsLocked = false;
      optionsTransfer = null;
      hideErrorBox('options-hint');
      hideErrorBox('options-copy-hint');
      hideErrorBox('options-share-hint');
      getElement('alphabetSelect').value = initialOptions.mapping;
      getElement('maxLength').value = initialOptions.length;
      getElement('classicalSelect').value = initialOptions.classical;
      getElement('pqSelect').value = initialOptions.pq;
      getElement('kdfSelect').value = initialOptions.kdf;
      updateCharacterCountBounds();
      break;

    case 1:
      appState.generationEventCounts.publicBundle = 0;
      attemptedTransfers.delete('myPublicBundleOut');
      bundleTransfer = null;
      appState.keys.pq = { pk: null, sk: null };
      appState.keys.classical = { pk: null, sk: null };
      appState.keys.nonce = null;
      appState.keys.publicBundle = null;
      appState.locks.publicKeyLocked = false;
      
      // Reset entropy for fresh key generation
      if (entropyCollector) {
        entropyCollector.reset();
      }

      clearElementById('myPublicKeyPQOut');
      clearElementById('myPublicKeyXOut');
      clearElementById('myNonceOut');
      clearElementById('myPublicBundleOut');
      clearElementById('userEntropyInput');
      
      hideErrorBox('step1-hint-box');
      hideErrorBox('public-bundle-share-hint');
      updateKeyStatusUI();
      break;
      
    case 2:
      hideErrorBox('step2-hint-box');
      break;

    case 3:
      clearPeerBundleState();
      validatedPeerBundleValue = null;
      appState.locks.ciphertextLocked = false;
      
      const peerBundleInput = getElement('peerPublicBundleIn');
      if (peerBundleInput) {
        peerBundleInput.readOnly = false;
        peerBundleInput.value = '';
        updateOutputCount(peerBundleInput.id);
        peerBundleInput.removeAttribute('aria-invalid');
      }
      hideErrorBox('step3-hint-box');
      hideErrorBox('peer-bundle-paste-hint');
      setNoticeVisible('peer-bundle-identical-warning', false);
      hideErrorBox('ciphertext-hint-box');
      hideErrorBox('ciphertext-share-hint');
      
      updateCiphertextActionUI();
      break;
      
    case 4:
      hideErrorBox('step4-hint-box');
      break;

    case 5:
      appState.secrets.pqFromPeer = null;
      appState.secrets.final = null;
      appState.secrets.rawPassword = null;
      appState.secrets.sasMaterial = null;
      
      const peerCiphertextInput = getElement('peerCiphertextIn');
      validatedPeerCiphertextValue = null;
      peerCiphertextComputing = false;
      peerCiphertextInput.value = '';
      updateOutputCount(peerCiphertextInput.id);
      peerCiphertextInput.readOnly = false;
      peerCiphertextInput.removeAttribute('aria-invalid');
      clearElementById('finalPasswordOut');
      clearSASFingerprint();
      hideErrorBox('sas-share-hint');
      hideErrorBox('step5-hint-box');
      hideErrorBox('peer-ciphertext-paste-hint');
      setNoticeVisible('peer-ciphertext-identical-warning', false);
      
      break;
  }
}

// ============================================================================
// 3. STEP 1: KEY GENERATION
// ============================================================================

function startExchange() {
  if (!updateFormatOptions()) return;
  if (appState.currentStep === 0) {
    appState.completed.add(0);
    goToStep(1);
    initMyKeys();
  } else {
    resetFromStep(1);
  }
}

function decodePublicBundleInput(input) {
  let bytes;
  try {
    bytes = CryptoAPI.decodeBase64(input.replace(/\s+/g, ''));
  } catch (err) {
    if (err instanceof DOMException && err.name === 'InvalidCharacterError') {
      throw localizedError('invalidBundleFormat');
    }
    throw err;
  }

  const options = getFormatOptions();
  const pqLength = CryptoAPI.PostQuantumKEM.getConstants(options.pq).publicKeySize;
  const classicalLength = CryptoAPI.ClassicalKeyExchange.getConstants(options.classical).publicKeySize;
  if (bytes.length < 36 || !CryptoAPI.constantTimeEquals(bytes.slice(0, 4), new TextEncoder().encode('PQS2'))) {
    throw localizedError('invalidBundleFormat');
  }
  if (!CryptoAPI.constantTimeEquals(bytes.slice(0, 36), getBundleHeader(options))) {
    throw localizedError('configurationMismatch');
  }
  if (bytes.length !== 36 + pqLength + classicalLength + 32) throw localizedError('invalidBundleFormat');
  return {
    bytes,
    pqPublicKey: bytes.slice(36, 36 + pqLength),
    classicalPublicKey: bytes.slice(36 + pqLength, 36 + pqLength + classicalLength),
    nonce: bytes.slice(36 + pqLength + classicalLength),
  };
}

function getBundleHeader(options) {
  const encoder = new TextEncoder();
  const config = JSON.stringify([options.classical, options.pq, options.kdf, options.mapping, options.length]);
  return CryptoAPI.concatBytes(encoder.encode('PQS2'), CryptoAPI.sha3_256(encoder.encode(config)));
}

/**
 * Initialize local keys (PQ + Classical + Nonce)
 * @param {boolean} regenerate - Whether this is a live regeneration
 */
async function initMyKeys(regenerate = false) {
  if (appState.locks.publicKeyLocked && regenerate) {
    return; // Don't regenerate if locked
  }
  const options = getFormatOptions();
  const isRSA = CryptoAPI.ClassicalKeyExchange.isRSA(options.classical);
  if (isRSA && rsaKeygenInFlight) {
    rsaKeygenPending = true;
    return;
  }
  if (isRSA) rsaKeygenInFlight = true;
  const generation = resetGeneration;
  let pqKeypair;
  let keysStored = false;
  try {
    // Generate both PQ and classical keys
    pqKeypair = CryptoAPI.PostQuantumKEM.keygen(entropyPool, options.pq);
    const classicalKeypair = isRSA
      ? await CryptoAPI.RSAOAEP.keygen(options.classical)
      : CryptoAPI.ClassicalECDH.keygen(entropyPool, options.classical);
    if (generation !== resetGeneration || appState.currentStep !== 1 || appState.locks.publicKeyLocked) return;
    const nonce = CryptoAPI.generateSeed("my-nonce", 32, entropyPool);
    
    // Store in state
    appState.keys.pq = {
      pk: pqKeypair.publicKey,
      sk: pqKeypair.secretKey
    };
    keysStored = true;
    appState.keys.classical = {
      pk: classicalKeypair.publicKey,
      sk: classicalKeypair.secretKey
    };
    appState.keys.nonce = nonce;
    
    // Create public bundle (all things peer needs)
    appState.keys.publicBundle = CryptoAPI.concatBytes(
      getBundleHeader(options),
      pqKeypair.publicKey,
      classicalKeypair.publicKey,
      nonce
    );
    
    // Display in UI
    displayElement('myPublicKeyPQOut', CryptoAPI.encodeBase64(pqKeypair.publicKey));
    displayElement('myPublicKeyXOut', CryptoAPI.encodeBase64(classicalKeypair.publicKey));
    displayElement('myNonceOut', CryptoAPI.encodeBase64(nonce));
    const publicBundle = CryptoAPI.encodeBase64(appState.keys.publicBundle);
    attemptedTransfers.delete('myPublicBundleOut');
    bundleTransfer = null;
    displayElement('myPublicBundleOut', publicBundle);
    appState.generationEventCounts.publicBundle = entropyPool.getEventCount();
    
    hideErrorBox('step1-hint-box');
    if (validatedPeerBundleValue !== null && getElement('peerPublicBundleIn').readOnly &&
        !appState.locks.publicKeyLocked) {
      lockPublicKey();
    }
    updateKeyStatusUI();
    updatePeerBundleActionUI();
    updateExchangeHints();
    updateHintUI(1);
    console.log("✓ Keys generated successfully");
  } catch (err) {
    if (generation !== resetGeneration || appState.currentStep !== 1 || appState.locks.publicKeyLocked) return;
    console.error("Error generating keys:", err);
    showErrorBox('step1-hint-box', err);
    updateKeyStatusUI();
    updatePeerBundleActionUI();
  } finally {
    if (!keysStored && pqKeypair) pqKeypair.secretKey.fill(0);
    if (isRSA) {
      rsaKeygenInFlight = false;
      if (rsaKeygenPending) {
        rsaKeygenPending = false;
        if (appState.currentStep === 1 && !appState.locks.publicKeyLocked &&
            CryptoAPI.ClassicalKeyExchange.isRSA(getFormatOptions().classical)) initMyKeys(true);
      }
    }
  }
}

/**
 * Lock the public bundle and advance.
 */
function lockPublicKey() {
  if (appState.currentStep !== 1 && !appState.completed.has(1)) return;
  if (!appState.keys.publicBundle || !getValue('myPublicBundleOut')) {
    showErrorBox('step1-hint-box', localizedError('keyNotReady'));
    return;
  }
  appState.locks.publicKeyLocked = true;
  updateKeyStatusUI();
  if (appState.completed.has(1)) {
    if (appState.currentStep === 2) {
      updateStepUI();
    }
    return;
  }
  appState.completed.add(1);
  goToStep(2);
}

/**
 * Update UI status indicator for key lock
 */
function updateKeyStatusUI() {
  const statusEl = getElement('keyStatus');
  if (!statusEl) return;
  const ready = !!appState.keys.publicBundle && !!getValue('myPublicBundleOut');
  updatePeerBundleActionUI();
  getElement('copyPublicBundleButton').disabled = !ready;
  updateOptionsShareUI();
  document.querySelectorAll('#step-1 [data-copy-when-fixed]').forEach((button) => {
    button.disabled = !appState.locks.publicKeyLocked || !ready;
  });
  
  if (localizedErrors.has('step1-hint-box')) {
    statusEl.textContent = t('keyFailed');
    statusEl.classList.remove('locked');
  } else if (appState.locks.publicKeyLocked) {
    statusEl.textContent = t('keyLocked');
    statusEl.classList.add('locked');
  } else {
    statusEl.textContent = t('keyGenerating');
    statusEl.classList.remove('locked');
  }
  statusEl.title = statusEl.textContent;
  updateGenerationActivity();
}

// ============================================================================
// 4. STEP 3: CIPHERTEXT GENERATION
// ============================================================================

function clearGeneratedCiphertextState() {
  ciphertextGenerationAttempt++;
  appState.generationEventCounts.ciphertext = 0;
  ciphertextTransfer = null;
  appState.secrets.pq = null;
  appState.secrets.classical = null;
  appState.ciphertextReady = false;
  clearElementById('myCiphertextOut');
}

function clearPeerBundleState() {
  clearGeneratedCiphertextState();
  appState.peer.bundle = null;
  appState.peer.pqPk = null;
  appState.peer.classicalPk = null;
  appState.peer.nonce = null;
}

function validatePeerBundle() {
  const field = getElement('peerPublicBundleIn');
  let bundle;
  try {
    if (!field.value.trim()) throw localizedError('peerKeyRequired');
    bundle = decodePublicBundleInput(field.value);
  } catch (err) {
    if (!['peerKeyRequired', 'invalidBundleFormat', 'configurationMismatch'].includes(err?.translationKey)) {
      throw err;
    }
    field.setAttribute('aria-invalid', 'true');
    showErrorBox('step3-hint-box', err, ['peerPublicBundleIn']);
    return null;
  }

  if (field.getAttribute('aria-invalid') === 'true') {
    field.removeAttribute('aria-invalid');
    hideErrorBox('step3-hint-box');
    updateHintUI(3);
  }
  return bundle;
}

/**
 * Validate the format while the partner bundle is edited.
 */
function processPeerBundle() {
  const field = getElement('peerPublicBundleIn');
  updateOutputCount(field.id);
  if (appState.currentStep < 1 || appState.currentStep > 3 || field.readOnly) return;
  peerBundleAttempt++;
  peerBundleGenerating = false;
  validatedPeerBundleValue = null;
  clearPeerBundleState();
  clearStepHint(3);
  const bundle = validatePeerBundle();
  if (bundle) {
    const { pqPublicKey, classicalPublicKey, nonce } = bundle;
    appState.peer.bundle = bundle.bytes;
    appState.peer.pqPk = pqPublicKey;
    appState.peer.classicalPk = classicalPublicKey;
    appState.peer.nonce = nonce;
    validatedPeerBundleValue = field.value;
    field.readOnly = true;
    hideErrorBox('step3-hint-box');
    if (appState.keys.publicBundle && !appState.locks.publicKeyLocked) lockPublicKey();
  }
  updateCiphertextActionUI();
  updatePeerBundleActionUI();
  updateExchangeHints();
}

function updatePeerBundleActionUI() {
  const field = getElement('peerPublicBundleIn');
  updatePasteActionUI(field, getElement('pastePeerBundleButton'));
  const completed = appState.completed.has(2);
  getElement('generateSecretButton').hidden = completed;
  getElement('generateSecretButton').disabled = !appState.locks.publicKeyLocked || !appState.keys.publicBundle ||
    !appState.peer.bundle || validatedPeerBundleValue !== field.value ||
    (field.readOnly && appState.currentStep >= 3 && appState.ciphertextReady) ||
    peerBundleGenerating;
}

async function generateSecret() {
  const field = getElement('peerPublicBundleIn');
  if (appState.currentStep < 1 || appState.currentStep > 3 || peerBundleGenerating ||
      (field.readOnly && appState.currentStep >= 3 && appState.ciphertextReady)) return;
  if (field.value !== validatedPeerBundleValue) {
    if (field.readOnly) {
      showErrorBox('step3-hint-box', localizedError('invalidBundleFormat'), ['peerPublicBundleIn']);
      return;
    }
    processPeerBundle();
  }
  if (!appState.peer.bundle || !appState.keys.publicBundle) {
    updatePeerBundleActionUI();
    return;
  }
  if (!appState.locks.publicKeyLocked) lockPublicKey();
  if (!appState.locks.publicKeyLocked) return;
  const attempt = ++peerBundleAttempt;
  peerBundleGenerating = true;
  field.readOnly = true;
  hideErrorBox('step3-hint-box');
  updatePeerBundleActionUI();
  try {
    const generated = await regenerateCiphertext();
    if (attempt !== peerBundleAttempt) return;
    if (!generated) {
      field.readOnly = false;
      hideErrorBox('ciphertext-hint-box');
      showErrorBox('step3-hint-box', localizedError('ciphertextGenerationError'));
      updateCiphertextActionUI();
      return;
    }

    field.readOnly = true;
    appState.completed.add(2);
    updateCiphertextActionUI();
    goToStep(3);
  } catch (err) {
    if (attempt !== peerBundleAttempt) return;
    console.error("Error processing peer bundle:", err);
    field.readOnly = false;
    clearGeneratedCiphertextState();
    appState.locks.ciphertextLocked = false;
    showErrorBox('step3-hint-box', err);
    updateCiphertextActionUI();
  } finally {
    if (attempt === peerBundleAttempt) {
      peerBundleGenerating = false;
      updatePeerBundleActionUI();
    }
  }
}

/**
 * Regenerate ciphertext (called on peer bundle input or entropy change)
 */
async function regenerateCiphertext() {
  if (!appState.peer.pqPk) return;
  const attempt = ++ciphertextGenerationAttempt;
  const generation = resetGeneration;
  const bundleAttempt = peerBundleAttempt;
  const options = getFormatOptions();
  const isRSA = CryptoAPI.ClassicalKeyExchange.isRSA(options.classical);
  let classicalSecret;
  try {
    // Create ciphertext using peer's public key
    const encResult = CryptoAPI.PostQuantumKEM.encapsulate(
      appState.peer.pqPk,
      entropyPool,
      options.pq
    );
    let classicalCiphertext = new Uint8Array();
    if (isRSA) {
      classicalSecret = CryptoAPI.generateSeed(`rsa-transport:${options.classical}`,
        CryptoAPI.ClassicalKeyExchange.getConstants(options.classical).contributionSize, entropyPool);
      classicalCiphertext = await CryptoAPI.RSAOAEP.encrypt(
        appState.peer.classicalPk, classicalSecret, options.classical);
    } else {
      classicalSecret = CryptoAPI.ClassicalECDH.computeSharedSecret(
        appState.keys.classical.sk, appState.peer.classicalPk, options.classical
      ).sharedSecret;
    }
    if (generation !== resetGeneration || attempt !== ciphertextGenerationAttempt ||
        bundleAttempt !== peerBundleAttempt || appState.locks.ciphertextLocked) {
      classicalSecret.fill(0);
      encResult.sharedSecret.fill(0);
      return false;
    }
    
    // Store ciphertext and prepare for peer
    const myCtToPeer = isRSA
      ? CryptoAPI.concatBytes(encResult.ciphertext, classicalCiphertext)
      : encResult.ciphertext;
    const encodedCiphertext = CryptoAPI.encodeBase64(myCtToPeer);
    appState.secrets.pq = encResult.sharedSecret;
    appState.secrets.classical = classicalSecret;
    displayElement('myCiphertextOut', encodedCiphertext);
    ciphertextTransfer = null;
    appState.ciphertextReady = true;
    appState.generationEventCounts.ciphertext = entropyPool.getEventCount();
    
    console.log("✓ Ciphertext generated");
    updateExchangeHints();
    updateCiphertextActionUI();
    return true;
  } catch (err) {
    if (classicalSecret) classicalSecret.fill(0);
    if (generation !== resetGeneration || attempt !== ciphertextGenerationAttempt ||
        bundleAttempt !== peerBundleAttempt || appState.locks.ciphertextLocked) return false;
    console.error("Error generating ciphertext:", err);
    appState.ciphertextReady = false;
    showErrorBox('ciphertext-hint-box', localizedError('ciphertextGenerationError'));
    updateExchangeHints();
    updateCiphertextActionUI();
    return false;
  }
}

/**
 * Lock ciphertext and advance.
 */
function lockCiphertext() {
  if (appState.currentStep !== 3 && !appState.completed.has(3)) return;
  if (!appState.ciphertextReady) {
    showErrorBox('ciphertext-hint-box', localizedError('ciphertextNotReady'));
    return;
  }
  if (appState.completed.has(3)) {
    if (appState.currentStep === 4) {
      updateStepUI();
    }
    return;
  }
  appState.locks.ciphertextLocked = true;
  appState.completed.add(3);
  updateCiphertextActionUI();
  updateStepUI();
  
  goToStep(4);
}

/**
 * Update ciphertext actions
 */
function updateCiphertextActionUI() {
  const copyButton = getElement('copyCiphertextButton');
  copyButton.disabled = !appState.ciphertextReady;
  updatePeerCiphertextActionUI();
  updateOptionsShareUI();
  getElement('ciphertextStatus').textContent = t(localizedErrors.has('ciphertext-hint-box')
    ? 'keyFailed' : appState.locks.ciphertextLocked ? 'ciphertextLocked' : 'ciphertextGenerating');
  getElement('ciphertextStatus').title = getElement('ciphertextStatus').textContent;
  updateGenerationActivity();
}

// ============================================================================
// 5. STEP 5: SHARED SECRET COMPUTATION
// ============================================================================

function validatePeerCiphertext() {
  const field = getElement('peerCiphertextIn');
  try {
    if (!field.value.trim()) throw localizedError('peerCiphertextRequired');
    let ciphertext;
    try {
      ciphertext = CryptoAPI.decodeBase64(field.value.replace(/\s+/g, ''));
    } catch (error) {
      if (error instanceof DOMException && error.name === 'InvalidCharacterError') {
        throw localizedError('invalidCiphertextFormat');
      }
      throw error;
    }
    const options = getFormatOptions();
    const expected = CryptoAPI.PostQuantumKEM.getConstants(options.pq).ciphertextSize +
      CryptoAPI.ClassicalKeyExchange.getConstants(options.classical).ciphertextSize;
    if (ciphertext.length !== expected) {
      throw localizedError('invalidCiphertextLength', { actual: ciphertext.length, expected });
    }
    field.removeAttribute('aria-invalid');
    hideErrorBox('step5-hint-box');
    return ciphertext;
  } catch (error) {
    if (!['peerCiphertextRequired', 'invalidCiphertextFormat', 'invalidCiphertextLength'].includes(error?.translationKey)) {
      throw error;
    }
    field.setAttribute('aria-invalid', 'true');
    showErrorBox('step5-hint-box', error, ['peerCiphertextIn']);
    return null;
  }
}

function processPeerCiphertext() {
  const field = getElement('peerCiphertextIn');
  updateOutputCount(field.id);
  if (appState.currentStep < 3 || !getElement('peerPublicBundleIn').readOnly || field.readOnly) return;
  peerCiphertextAttempt++;
  peerCiphertextComputing = false;
  validatedPeerCiphertextValue = null;
  clearStepHint(5);
  if (validatePeerCiphertext()) {
    validatedPeerCiphertextValue = field.value;
    updateExchangeHints();
    if (appState.ciphertextReady) {
      computeSharedSecret();
      return;
    }
  }
  updateExchangeHints();
  updatePeerCiphertextActionUI();
}

function updatePeerCiphertextActionUI() {
  const field = getElement('peerCiphertextIn');
  updatePasteActionUI(field, getElement('pastePeerCiphertextButton'));
  const button = getElement('computeSharedSecretButton');
  const completed = appState.completed.has(5);
  const failed = localizedErrors.has('step5-hint-box');
  button.dataset.i18n = 'showSecret';
  button.textContent = t(button.dataset.i18n);
  button.hidden = appState.currentStep < 3 || (appState.currentStep === 5 && completed);
  button.disabled = peerCiphertextComputing || (!completed && !failed) || (!completed && (
    !appState.locks.ciphertextLocked || !appState.ciphertextReady ||
    validatedPeerCiphertextValue !== field.value || field.readOnly));
}

function showSharedSecret() {
  if (appState.completed.has(5) && appState.secrets.rawPassword && appState.secrets.sasMaterial) {
    secretVisible = false;
    goToStep(5);
  } else {
    computeSharedSecret();
  }
}

/**
 * Compute final shared secret from peer's ciphertext
 */
async function computeSharedSecret() {
  const field = getElement('peerCiphertextIn');
  if (appState.currentStep < 3 || !getElement('peerPublicBundleIn').readOnly ||
      field.readOnly || peerCiphertextComputing) return;
  if (field.value !== validatedPeerCiphertextValue) {
    processPeerCiphertext();
    return;
  }
  if (field.value !== validatedPeerCiphertextValue || !appState.ciphertextReady) return;
  const peerCtToMe = validatePeerCiphertext();
  if (!peerCtToMe) {
    updatePeerCiphertextActionUI();
    return;
  }
  if (!appState.locks.ciphertextLocked) lockCiphertext();
  if (!appState.locks.ciphertextLocked) return;
  const attempt = ++peerCiphertextAttempt;
  peerCiphertextComputing = true;
  updatePeerCiphertextActionUI();
  try {
    // Decapsulate to recover peer's shared secret
    const options = getFormatOptions();
    const pqCiphertextSize = CryptoAPI.PostQuantumKEM.getConstants(options.pq).ciphertextSize;
    const decResult = CryptoAPI.PostQuantumKEM.decapsulate(
      peerCtToMe.slice(0, pqCiphertextSize),
      appState.keys.pq.sk,
      options.pq
    );
    const pqFromPeer = decResult.sharedSecret;
    
    const myCiphertext = CryptoAPI.decodeBase64(getValue('myCiphertextOut'));
    const bundleOrder = comparePublicBytes(appState.keys.publicBundle, appState.peer.bundle);
    // Ciphertexts break ties for self-exchanges or identical bundles.
    const localFirst = bundleOrder === 0
      ? comparePublicBytes(peerCtToMe, myCiphertext) <= 0
      : bundleOrder < 0;
    const ssPqA = localFirst ? pqFromPeer : appState.secrets.pq;
    const ssPqB = localFirst ? appState.secrets.pq : pqFromPeer;
    
    // Derive final hybrid secret
    const isRSA = CryptoAPI.ClassicalKeyExchange.isRSA(options.classical);
    let rsaFromPeer;
    let classicalSecret = appState.secrets.classical;
    if (isRSA) {
      rsaFromPeer = await CryptoAPI.RSAOAEP.decrypt(
        appState.keys.classical.sk, peerCtToMe.slice(pqCiphertextSize), options.classical);
      try {
        if (rsaFromPeer.length !== CryptoAPI.ClassicalKeyExchange.getConstants(options.classical).contributionSize) {
          throw new Error('Invalid RSA shared secret length');
        }
        if (attempt !== peerCiphertextAttempt || appState.currentStep < 4) return;
        classicalSecret = CryptoAPI.concatBytes(
          localFirst ? rsaFromPeer : appState.secrets.classical,
          localFirst ? appState.secrets.classical : rsaFromPeer);
      } finally {
        rsaFromPeer.fill(0);
      }
    }
    let derived;
    try {
      derived = await CryptoAPI.deriveHybridSecrets({
        pqSharedSecretA: ssPqA,
        pqSharedSecretB: ssPqB,
        classicalSharedSecret: classicalSecret,
        publicBundleA: localFirst ? appState.keys.publicBundle : appState.peer.bundle,
        publicBundleB: localFirst ? appState.peer.bundle : appState.keys.publicBundle,
        ciphertextA: localFirst ? peerCtToMe : myCiphertext,
        ciphertextB: localFirst ? myCiphertext : peerCtToMe,
        classical: options.classical,
        pq: options.pq,
        kdf: options.kdf,
        alphabet: ALPHABETS[options.mapping],
        length: options.length
      });
    } finally {
      if (isRSA) classicalSecret.fill(0);
    }
    const { secret: finalSecret, sasMaterial } = derived;
    
    if (attempt !== peerCiphertextAttempt || appState.currentStep < 4) return;
    field.readOnly = true;
    appState.secrets.pqFromPeer = pqFromPeer;
    appState.secrets.final = finalSecret;
    appState.secrets.rawPassword = finalSecret;
    appState.secrets.sasMaterial = sasMaterial;
    
    // Prepare the result without leaving the exchange step.
    appState.completed.add(4);
    appState.completed.add(5);
    updateFormatOptions();
    updateStepUI();
    
    console.log("✓ Shared secret computed successfully");
  } catch (err) {
    if (attempt !== peerCiphertextAttempt) return;
    console.error("Error computing secret:", err);
    showErrorBox('step5-hint-box', err?.code === 'OUTPUT_SAMPLING_EXHAUSTED'
      ? localizedError('outputSamplingFailed') : err);
  } finally {
    if (attempt === peerCiphertextAttempt) {
      peerCiphertextComputing = false;
      updatePeerCiphertextActionUI();
    }
  }
}

/**
 * Display password in step 5
 */
function displayPasswordOutput() {
  if (!appState.secrets.rawPassword) return;

  displayElement('finalPasswordOut', appState.secrets.rawPassword);
  updateSASFingerprint();
}

// ============================================================================
// 6. STEP 5: DISPLAY & ENCODING
// ============================================================================

/**
 * Display the SAS fingerprint independently of the shared-secret mapping
 */
function updateSASFingerprint() {
  if (!appState.secrets.sasMaterial) return;
  
  const sas = CryptoAPI.encodeToAlphabet(appState.secrets.sasMaterial, 'abcdefghijklmnopqrstuvwxyz', 8);
  getElement('sasFingerprint').textContent = `${sas.slice(0, 4)}-${sas.slice(4)}`;
  updateCompletionUI();
}

function clearSASFingerprint() {
  secretVisible = false;
  getElement('sasFingerprint').textContent = '____-____';
  updateCompletionUI();
}

function isSASReady() {
  return appState.currentStep === 5 && appState.completed.has(5) && !!appState.secrets.sasMaterial &&
    /^[a-z]{4}-[a-z]{4}$/.test(getOutputText('sasFingerprint'));
}

function updateCompletionUI() {
  const visible = isSASReady() && !!getValue('finalPasswordOut');
  getElement('step5-content').hidden = !visible;
  getElement('completion-success').hidden = !visible;
  setNoticeVisible('sasSection', visible);
  updateSecretVisibility();
  updateOptionsShareUI();
}

function updateSecretVisibility() {
  const ready = isSASReady() && !!getValue('finalPasswordOut');
  if (!ready) secretVisible = false;
  const revealed = ready && secretVisible;
  getElement('secretMask').hidden = revealed;
  getElement('finalPasswordOut').closest('[data-control]').hidden = !revealed;
  if (revealed) updateOutputFieldHeight(getElement('finalPasswordOut'));
  const button = getElement('toggleSecretButton');
  button.disabled = !ready;
  button.setAttribute('aria-pressed', String(revealed));
  button.dataset.i18nAriaLabel = revealed ? 'hideSecret' : 'revealSecret';
  button.dataset.i18nTitle = button.dataset.i18nAriaLabel;
  button.setAttribute('aria-label', t(button.dataset.i18nAriaLabel));
  button.title = t(button.dataset.i18nTitle);
}

function toggleSecretVisibility() {
  secretVisible = !secretVisible;
  updateSecretVisibility();
}

// ============================================================================
// 7. ENTROPY COLLECTION (Centralized)
// ============================================================================

/**
 * Centralized Entropy Collector
 * Captures all entropy sources: mouse, touch, keyboard timing, random events
 */
class EntropyCollector {
  constructor(entropyPool) {
    this.pool = entropyPool;
    this.listeners = null;
    this.timeoutHandle = null;
  }

  start() {
    if (this.listeners) return;
    this.listeners = new AbortController();
    const options = { passive: true, signal: this.listeners.signal };

    if (window.PointerEvent) {
      window.addEventListener('pointermove', (e) => this.recordPointer(e), options);
      window.addEventListener('pointerdown', (e) => this.recordPointer(e), options);
    } else {
      window.addEventListener('mousemove', (e) => this.recordPointer(e), options);
      window.addEventListener('mousedown', (e) => this.recordPointer(e), options);
      const recordTouches = (e) => {
        for (const touch of e.changedTouches) {
          this.recordPointer(touch, e.target);
        }
      };
      window.addEventListener('touchmove', recordTouches, options);
      window.addEventListener('touchstart', recordTouches, options);
    }

    window.addEventListener('keydown', () => {
      this.pool.absorb(new Uint8Array(0));
    }, options);
    getElement('userEntropyInput').addEventListener('input', () => {
      this.recordText(getValue('userEntropyInput'));
    }, options);

    this.startPeriodicSampling();
    console.log("✓ Entropy collection started");
  }

  stop() {
    if (!this.listeners) return;
    this.listeners.abort();
    this.listeners = null;
    clearTimeout(this.timeoutHandle);
    this.timeoutHandle = null;
    console.log("✓ Entropy collection stopped");
  }

  recordPointer(e, target = e.target) {
    if (target === getElement('entropyPad')) {
      target.dataset.collected = 'true';
    }
    this.pool.absorbPointer(e.clientX, e.clientY, e.pressure ?? e.force ?? 0);
  }

  recordText(text) {
    this.pool.absorbText(text);
  }

  startPeriodicSampling() {
    const sample = () => {
      if (!this.listeners) return;
      const bytes = new Uint8Array(32);
      CryptoAPI.getSecureRandomValues(bytes);
      this.pool.absorb(bytes);
      this.timeoutHandle = setTimeout(sample, 500);
    };

    this.timeoutHandle = setTimeout(sample, 500);
  }

  reset() {
    const collecting = this.listeners !== null;
    this.stop();
    this.pool.reset();
    const pad = getElement('entropyPad');
    delete pad.dataset.collected;
    pad.textContent = t('entropyPad');
    if (collecting) this.start();
  }
}

// Global entropy collector instance
let entropyCollector = null;

/**
 * Update entropy counter UI
 */
function updateGenerationActivity(captured = false) {
  const poolCount = entropyPool.getEventCount();
  for (const [step, count, locked, failed] of [
    ['step-1', appState.generationEventCounts.publicBundle, appState.locks.publicKeyLocked, localizedErrors.has('step1-hint-box')],
    ['step-2', appState.generationEventCounts.ciphertext, appState.locks.ciphertextLocked, localizedErrors.has('ciphertext-hint-box')],
  ]) {
    const item = getElement(step);
    const status = item.querySelector('.step-status');
    const generating = item.classList.contains('active') && !locked && !failed;
    status.dataset.generating = String(generating);
    status.querySelector('[data-generation-count]').textContent = t('generationActivity', { count });
    const signal = status.querySelector('.capture-signal');
    if (!generating || poolCount === 0) {
      signal.getAnimations().forEach((animation) => animation.cancel());
    } else if (captured && signal.getAnimations().length === 0 &&
        !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      signal.animate([
        { transform: 'scale(1)', opacity: 0.4 },
        { transform: 'scale(1.8)', opacity: 1, offset: 0.3 },
        { transform: 'scale(1)', opacity: 0.4 },
      ], { duration: 400 });
    }
  }
}

function updateEntropyUI() {
  const countEl = getElement('entropyCount');
  if (countEl) {
    const count = entropyPool.getEventCount();
    countEl.textContent = t('entropyCount', { count });
    const pad = getElement('entropyPad');
    if (pad.dataset.collected) {
      pad.textContent = t('entropyCollected', { count });
    }
    updateGenerationActivity();
  }
}

/**
 * Setup entropy collection (centralized)
 */
function throttleEntropyUpdates(callback, intervalMs) {
  let pending = null;
  let lastRun = -Infinity;
  return () => {
    if (pending !== null) return;
    const delay = Math.max(0, lastRun + intervalMs - performance.now());
    pending = setTimeout(() => {
      pending = null;
      lastRun = performance.now();
      callback();
    }, delay);
  };
}

function setupEntropyListeners() {
  entropyPool.addEventListener('change', () => {
    updateEntropyUI();
    updateGenerationActivity(entropyPool.getEventCount() > 0);
  });
  entropyPool.addEventListener('change', throttleEntropyUpdates(() => {
    if (getElement('step-0').getAttribute('data-expanded') === 'true') {
      refreshOptionsPreview();
    }
  }, 200));
  entropyPool.addEventListener('change', throttleEntropyUpdates(() => {
    if (appState.currentStep === 1 && !appState.locks.publicKeyLocked) initMyKeys(true);
  }, 200));
  entropyPool.addEventListener('change', throttleEntropyUpdates(() => {
    if (appState.currentStep === 3 && !appState.locks.ciphertextLocked &&
        getElement('peerPublicBundleIn').readOnly && appState.peer.pqPk && appState.ciphertextReady) {
      regenerateCiphertext();
    }
  }, 200));
  entropyCollector = new EntropyCollector(entropyPool);
  entropyCollector.start();
}

// ============================================================================
// 8. ALPHABETS & ENCODING
// ============================================================================

const ALPHABETS = {
  ascii94: Array.from({ length: 94 }, (_, i) => String.fromCharCode(33 + i)).join(''),
  base85: "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~",
  base64url: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
  base62: "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
  base58: "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
  hex: "0123456789abcdef"
};

const characterLimits = new Map();

function getMaximumCharacterCount(mapping, kdf = getElement('kdfSelect').value) {
  if (!Object.hasOwn(ALPHABETS, mapping)) throw new Error(`Unsupported character mapping: ${mapping}`);
  const maxBytes = CryptoAPI.KeyDerivation.maxBytes(kdf);
  if (maxBytes === null) return null;
  const cacheKey = `${mapping}:${maxBytes}`;
  if (characterLimits.has(cacheKey)) return characterLimits.get(cacheKey);
  const base = BigInt(ALPHABETS[mapping].length);
  const limit = 1n << BigInt(maxBytes * 8);
  let count = Math.floor(maxBytes * 8 / Math.log2(Number(base)));
  while (base ** BigInt(count) > limit) count--;
  while (base ** BigInt(count + 1) <= limit) count++;
  characterLimits.set(cacheKey, count);
  return count;
}

function updateCharacterCountBounds() {
  const field = getElement('maxLength');
  const mapping = getElement('alphabetSelect').value;
  if (Object.hasOwn(ALPHABETS, mapping) &&
      ['HKDF-SHA-512', 'HKDF-SHA3-512', 'BLAKE3'].includes(getElement('kdfSelect').value)) {
    const max = getMaximumCharacterCount(mapping);
    if (max === null) {
      field.removeAttribute('max');
      field.title = t('characterCountUnbounded');
    } else {
      field.max = String(max);
      field.title = t('characterCountRange', { max });
    }
  } else {
    field.removeAttribute('max');
    field.title = '';
  }
}

function updateCharacterMapping() {
  updateCharacterCountBounds();
  return updateFormatOptions();
}

function updateCharacterCount() {
  const field = getElement('maxLength');
  if (/^0+$/.test(field.value)) field.value = '';
  return updateFormatOptions();
}

function invalidFormatFields(mapping, lengthText) {
  const length = Number(lengthText);
  const fields = [];
  const validKdf = ['HKDF-SHA-512', 'HKDF-SHA3-512', 'BLAKE3'].includes(getElement('kdfSelect').value);
  if (!CryptoAPI.ClassicalKeyExchange.isSupported(getElement('classicalSelect').value)) fields.push('classicalSelect');
  if (!['ML-KEM-768', 'ML-KEM-1024'].includes(getElement('pqSelect').value)) fields.push('pqSelect');
  if (!Object.hasOwn(ALPHABETS, mapping)) fields.push('alphabetSelect');
  if (!validKdf) fields.push('kdfSelect');
  if (!/^[1-9]\d*$/.test(lengthText) || !Number.isSafeInteger(length) ||
      (validKdf && Object.hasOwn(ALPHABETS, mapping) &&
       getMaximumCharacterCount(mapping) !== null && length > getMaximumCharacterCount(mapping))) fields.push('maxLength');
  return fields;
}

function validateFormatOptions(mapping, lengthText) {
  if (invalidFormatFields(mapping, lengthText).length) {
    throw localizedError('invalidFormatOptions');
  }
  const classical = getElement('classicalSelect').value;
  const pq = getElement('pqSelect').value;
  const kdf = getElement('kdfSelect').value;
  if (!CryptoAPI.ClassicalKeyExchange.isSupported(classical) ||
      !['ML-KEM-768', 'ML-KEM-1024'].includes(pq) ||
      !['HKDF-SHA-512', 'HKDF-SHA3-512', 'BLAKE3'].includes(kdf)) {
    throw localizedError('invalidFormatOptions');
  }
  return { mapping, length: Number(lengthText), classical, pq, kdf };
}

function getFormatOptions() {
  return validateFormatOptions(getElement('alphabetSelect').value, getElement('maxLength').value);
}

function updatePreviewStatus() {
  const unavailable = !getValue('secretPreview') && localizedErrors.has('options-hint');
  const key = unavailable ? 'previewUnavailable' : appState.completed.has(0) ? 'previewStopped' : 'previewGenerating';
  getElement('previewStatus').textContent = t(key);
}

function refreshOptionsPreview() {
  if (appState.completed.has(0)) return;
  let options;
  try {
    options = getFormatOptions();
  } catch (error) {
    if (error.translationKey !== 'invalidFormatOptions') throw error;
    clearElementById('secretPreview');
    if (!localizedErrors.has('options-hint')) {
      showErrorBox('options-hint', error, invalidFormatFields(getElement('alphabetSelect').value, getElement('maxLength').value));
    }
    updatePreviewStatus();
    return;
  }
  try {
    const bytes = CryptoAPI.getSecureRandomValues(new Uint8Array(32));
    try {
      displayElement('secretPreview',
        CryptoAPI.sampleSharedSecret('BLAKE3', bytes, ALPHABETS[options.mapping], options.length));
    } finally {
      bytes.fill(0);
    }
  } catch (error) {
    console.error('Error generating preview:', error);
    clearElementById('secretPreview');
    showErrorBox('options-hint', localizedError('previewFailed'));
    updatePreviewStatus();
    return;
  }
  if (localizedErrors.get('options-hint')?.translationKey === 'previewFailed') {
    hideErrorBox('options-hint');
  }
  updatePreviewStatus();
}

function updateFormatOptions() {
  updateCharacterCountBounds();
  updateFieldDescriptions();
  updateOutputCounts();
  updateOptionsShareUI();
  let options;
  try {
    options = getFormatOptions();
  } catch (error) {
    if (error.translationKey !== 'invalidFormatOptions') throw error;
    showErrorBox('options-hint', error, invalidFormatFields(getElement('alphabetSelect').value, getElement('maxLength').value));
    if (!appState.completed.has(0)) {
      clearElementById('secretPreview');
    }
    clearElementById('finalPasswordOut');
    clearSASFingerprint();
    updatePreviewStatus();
    return false;
  }
  hideErrorBox('options-hint');
  if (getElement('step-0').getAttribute('data-expanded') === 'true') refreshOptionsPreview();
  displayPasswordOutput(options);
  return true;
}

function applyOptionsFromUrl() {
  const params = new URLSearchParams(location.search);
  const names = ['classical', 'pq', 'kdf', 'mapping', 'length'];
  if (!names.some((name) => params.has(name))) return false;
  try {
    if (names.some((name) => params.getAll(name).length > 1)) {
      throw localizedError('invalidFormatOptions');
    }
    for (const [name, id] of [['classical', 'classicalSelect'], ['pq', 'pqSelect'], ['kdf', 'kdfSelect']]) {
      if (params.has(name)) getElement(id).value = params.get(name);
    }
    if (!getElement('classicalSelect').value || !getElement('pqSelect').value || !getElement('kdfSelect').value) {
      throw localizedError('invalidFormatOptions');
    }
    const mapping = params.has('mapping') ? params.get('mapping') : getElement('alphabetSelect').value;
    const length = params.has('length') ? params.get('length') : getElement('maxLength').value;
    const options = validateFormatOptions(mapping, length);
    getElement('alphabetSelect').value = options.mapping;
    getElement('maxLength').value = String(options.length);
    updateCharacterCountBounds();
    return names.every((name) => params.has(name));
  } catch (error) {
    if (error.translationKey !== 'invalidFormatOptions') throw error;
    getElement('alphabetSelect').value = '';
    showErrorBox('options-hint', localizedError('invalidOptionsLink'), ['alphabetSelect']);
    return false;
  }
}

function getOptionsLink(options) {
  const url = new URL(location.href);
  url.username = '';
  url.password = '';
  url.search = '';
  url.hash = '';
  url.searchParams.set('classical', options.classical);
  url.searchParams.set('pq', options.pq);
  url.searchParams.set('kdf', options.kdf);
  url.searchParams.set('mapping', options.mapping);
  url.searchParams.set('length', String(options.length));
  return url.href;
}

function getShareRestriction(data) {
  if (data.url && location.protocol !== 'https:' && location.protocol !== 'http:') {
    return 'sharingLocalLinkRestriction';
  }
  if (!window.isSecureContext) return 'sharingInsecureRestriction';
  if (typeof navigator.share !== 'function') return 'sharingBrowserRestriction';
  if (typeof navigator.canShare === 'function' && !navigator.canShare(data)) {
    return 'sharingDataRestriction';
  }
  return null;
}

function prepareShareContext() {
  if (preparedShareFrame) return;
  const frame = document.createElement('iframe');
  frame.hidden = true;
  frame.setAttribute('allow', 'web-share');
  frame.dataset.nativeShareContext = 'prepared';
  document.body.append(frame);
  preparedShareFrame = frame;
}

function canShareInPreparedContext(data) {
  const shareNavigator = preparedShareFrame?.contentWindow?.navigator;
  return typeof shareNavigator?.share === 'function' &&
    (typeof shareNavigator.canShare !== 'function' || shareNavigator.canShare(data));
}

async function shareInPreparedContext(data) {
  if (!canShareInPreparedContext(data)) {
    throw new DOMException('The isolated context cannot share these data.', 'NotSupportedError');
  }
  activeShareFrame?.remove();
  const frame = preparedShareFrame;
  preparedShareFrame = null;
  activeShareFrame = frame;
  frame.dataset.nativeShareContext = 'active';
  prepareShareContext();
  const shareWindow = frame.contentWindow;
  const ShareDOMException = shareWindow.DOMException;
  try {
    await shareWindow.navigator.share(data);
  } catch (error) {
    if (error instanceof ShareDOMException) throw new DOMException(error.message, error.name);
    throw error;
  } finally {
    frame.remove();
    if (activeShareFrame === frame) activeShareFrame = null;
  }
}

async function shareNatively(data) {
  if (useIsolatedSharing) return shareInPreparedContext(data);
  try {
    await navigator.share(data);
  } catch (error) {
    if (!(error instanceof DOMException) || error.name !== 'InvalidStateError' ||
        !navigator.userActivation?.isActive || !canShareInPreparedContext(data)) throw error;
    // Firefox Android can leave a share pending per Navigator (Mozilla bug 2063832).
    console.warn('Retrying native sharing in an isolated same-origin context:', error);
    useIsolatedSharing = true;
    return shareInPreparedContext(data);
  }
}

function updateOptionsShareUI() {
  const optionsLocked = appState.locks.optionsLocked || appState.completed.has(0);
  getElement('optionsFields').disabled = optionsLocked;
  getElement('outputOptionsFields').disabled = optionsLocked;
  getElement('maxLength').readOnly = optionsLocked;
  const linkReason = getShareRestriction({ url: location.href });
  const bundleReason = getShareRestriction({ text: getValue('myPublicBundleOut') || 'Public Bundle' });
  const ciphertextReason = getShareRestriction({ text: getValue('myCiphertextOut') || 'Ciphertext' });
  const sasReason = getShareRestriction({ text: getOutputText('sasFingerprint') || 'SAS' });
  const linkButton = getElement('shareOptionsLinkButton');
  const canShareOptions = !linkReason && !optionsSharingFailed;
  linkButton.hidden = !canShareOptions;
  // Native sharing handles concurrency; its promise can outlive the dialog.
  linkButton.disabled = !canShareOptions;
  getElement('copyOptionsLinkButton').hidden = canShareOptions;
  if (optionsTransfer && !matchesCurrentOptions(optionsTransfer)) optionsTransfer = null;
  const optionsHint = getElement('options-transfer-hint');
  const optionsHintKey = optionsTransfer?.key || (canShareOptions ? 'hintShareOptions' : 'hintCopyOptions');
  optionsHint.dataset.i18n = optionsHintKey;
  optionsHint.textContent = t(optionsHintKey);
  setNoticeKey(optionsHint, optionsHintKey);
  setNoticeVisible('options-transfer-hint', true);
  const bundleButton = getElement('sharePublicBundleButton');
  const canShareBundle = !bundleReason && !publicBundleSharing.failed;
  bundleButton.hidden = !canShareBundle;
  bundleButton.disabled = !canShareBundle ||
    !appState.keys.publicBundle || !getValue('myPublicBundleOut');
  getElement('copyPublicBundleButton').hidden = canShareBundle;
  const ciphertextButton = getElement('shareCiphertextButton');
  const canShareCiphertext = !ciphertextReason && !ciphertextSharing.failed;
  ciphertextButton.hidden = !canShareCiphertext;
  ciphertextButton.disabled = !canShareCiphertext ||
    !appState.ciphertextReady || !getValue('myCiphertextOut');
  getElement('copyCiphertextButton').hidden = canShareCiphertext;
  const canShareSAS = !sasReason && !sasSharing.failed;
  const sasButton = getElement('shareSASButton');
  sasButton.hidden = !canShareSAS;
  sasButton.disabled = !canShareSAS || !isSASReady();
  const sasCopyButton = getElement('copySASButton');
  sasCopyButton.hidden = canShareSAS;
  sasCopyButton.disabled = !isSASReady();
  for (const [phase, copyKey, shareKey, canShare] of [
    [2, 'hintSendBundleValidated', 'hintShareBundle', canShareBundle],
    [4, 'hintSendCiphertext', 'hintShareCiphertext', canShareCiphertext],
  ]) {
    if ([copyKey, shareKey].includes(appState.hints.get(phase))) {
      updateExchangeHint(phase, canShare ? shareKey : copyKey);
    }
  }
  const reasons = new Set([linkReason, bundleReason, ciphertextReason, sasReason].filter(Boolean));
  const explanation = getElement('sharingExplanation');
  explanation.hidden = !getElement('show-explanations').checked || reasons.size === 0;
  explanation.querySelectorAll('[data-sharing-reason]').forEach((paragraph) => {
    paragraph.hidden = !reasons.has(paragraph.dataset.sharingReason);
  });
  // Existing same-origin frames receive activation from the next trusted user click.
  if (!linkReason || !bundleReason || !ciphertextReason || !sasReason) prepareShareContext();
  return canShareOptions;
}

function getErrorReason(error) {
  return error instanceof Error || error instanceof DOMException
    ? `${error.name}: ${error.message}`
    : String(error);
}

function sharingError(error) {
  return localizedError('sharingFailed', { reason: getErrorReason(error) });
}

async function shareExchangeOutput(fieldId, hintId, ready, missingKey, state, buttonId) {
  const text = getOutputText(fieldId);
  if (!ready || !text) {
    showErrorBox(hintId, localizedError(missingKey));
    return;
  }
  if (state.failed) {
    updateOptionsShareUI();
    return;
  }
  const reason = getShareRestriction({ text });
  if (reason) {
    console.warn(`Cannot share ${fieldId}:`, t(reason));
    updateOptionsShareUI();
    return;
  }
  const generation = resetGeneration;
  const attempt = ++state.attempt;
  clearCopyFeedback(getElement(buttonId));
  updateOptionsShareUI();
  hideErrorBox(hintId);
  try {
    const transferAttempt = markTransferAttempt(fieldId);
    await shareNatively({ text });
    if (generation !== resetGeneration || attempt !== state.attempt || getOutputText(fieldId) !== text) return;
    markTransferSuccess(fieldId, text, 'Shared', transferAttempt);
    showCopyFeedback(getElement(buttonId));
  } catch (error) {
    if (generation !== resetGeneration || attempt !== state.attempt ||
        (error instanceof DOMException && error.name === 'AbortError')) return;
    console.error(`Error sharing ${fieldId}:`, error);
    state.failed = true;
    showErrorBox(hintId, sharingError(error));
  } finally {
    updateOptionsShareUI();
  }
}

function sharePublicBundle() {
  return shareExchangeOutput('myPublicBundleOut', 'public-bundle-share-hint',
    !!appState.keys.publicBundle, 'keyNotReady', publicBundleSharing, 'sharePublicBundleButton');
}

function shareCiphertext() {
  return shareExchangeOutput('myCiphertextOut', 'ciphertext-share-hint',
    appState.ciphertextReady, 'ciphertextNotReady', ciphertextSharing, 'shareCiphertextButton');
}

function shareSAS() {
  return shareExchangeOutput('sasFingerprint', 'sas-share-hint',
    isSASReady(), 'sasNotReady', sasSharing, 'shareSASButton');
}

function copySAS(button) {
  return copyText('sasFingerprint', button);
}

async function shareOptionsLink() {
  if (!updateOptionsShareUI() || !updateFormatOptions()) return;
  const options = getFormatOptions();
  const url = getOptionsLink(options);
  const generation = resetGeneration;
  const attempt = ++optionsShareAttempt;
  clearCopyFeedback(getElement('shareOptionsLinkButton'));
  appState.locks.optionsLocked = true;
  optionsTransfer = null;
  updateOptionsShareUI();
  hideErrorBox('options-share-hint');
  try {
    await shareNatively({ url });
    if (generation !== resetGeneration || attempt !== optionsShareAttempt) return;
    if (!matchesCurrentOptions(options)) {
      showErrorBox('options-share-hint', localizedError('optionsChanged'));
      return;
    }
    optionsTransfer = { ...options, key: 'optionsLinkShared' };
    showCopyFeedback(getElement('shareOptionsLinkButton'));
  } catch (error) {
    if (generation !== resetGeneration || attempt !== optionsShareAttempt ||
        (error instanceof DOMException && error.name === 'AbortError')) return;
    console.error('Error sharing options link:', error);
    optionsSharingFailed = true;
    showErrorBox('options-share-hint', sharingError(error));
  } finally {
    updateOptionsShareUI();
  }
}

async function copyOptionsLink(btn) {
  if (!updateFormatOptions()) return;
  const options = getFormatOptions();
  const url = getOptionsLink(options);
  const generation = resetGeneration;
  optionsTransfer = null;
  updateOptionsShareUI();
  try {
    await navigator.clipboard.writeText(url);
  } catch (error) {
    if (generation !== resetGeneration) return;
    console.error('Error copying options link:', error);
    showErrorBox('options-copy-hint', localizedError('clipboardFailed'));
    return;
  }
  if (generation !== resetGeneration) return;
  if (!matchesCurrentOptions(options)) {
    showErrorBox('options-copy-hint', localizedError('optionsChanged'));
    return;
  }
  hideErrorBox('options-copy-hint');
  appState.locks.optionsLocked = true;
  optionsTransfer = { ...options, key: 'optionsLinkCopied' };
  updateOptionsShareUI();
  showCopyFeedback(btn);
}

function matchesCurrentOptions(options) {
  const length = getValue('maxLength');
  return getValue('alphabetSelect') === options.mapping &&
    getValue('classicalSelect') === options.classical && getValue('pqSelect') === options.pq &&
    getValue('kdfSelect') === options.kdf &&
    /^\d+$/.test(length) && Number(length) === options.length;
}

function updatePasteActionUI(field, button) {
  button.dataset.i18n = field.readOnly ? 'clearPeerInput' : 'pasteClipboard';
  button.dataset.i18nTitle = field.readOnly ? 'clearPeerInputDescription' : 'pasteClipboardDescription';
  button.textContent = t(button.dataset.i18n);
  button.title = t(button.dataset.i18nTitle);
  button.disabled = field.matches(':disabled');
}

async function pastePeerInput(fieldId) {
  const hints = {
    peerPublicBundleIn: 'peer-bundle-paste-hint',
    peerCiphertextIn: 'peer-ciphertext-paste-hint',
  };
  if (!Object.hasOwn(hints, fieldId)) throw new Error(`Unknown clipboard paste field: ${fieldId}`);
  const hintId = hints[fieldId];
  const field = getElement(fieldId);
  if (field.matches(':disabled')) {
    console.warn('Cannot paste into an unavailable partner field:', fieldId);
    return;
  }
  if (field.readOnly) {
    const fromStep = fieldId === 'peerPublicBundleIn' ? 2 : 4;
    resetStepRange(fromStep);
    goToStep(Math.min(appState.currentStep, fromStep));
    return;
  }
  const generation = resetGeneration;
  const originalValue = field.value;
  const attempt = (pasteAttempts.get(fieldId) || 0) + 1;
  pasteAttempts.set(fieldId, attempt);
  const isCurrent = () => generation === resetGeneration && attempt === pasteAttempts.get(fieldId) &&
    field.value === originalValue && !field.readOnly && !field.matches(':disabled');
  let text;
  try {
    if (typeof navigator.clipboard?.readText !== 'function') {
      throw new DOMException('Reading the clipboard is not supported in this browser.', 'NotSupportedError');
    }
    text = await navigator.clipboard.readText();
  } catch (error) {
    if (!isCurrent()) return;
    console.error('Error reading clipboard:', error);
    showErrorBox(hintId, localizedError('clipboardReadFailed', { reason: getErrorReason(error) }));
    return;
  }
  if (!isCurrent()) return;
  hideErrorBox(hintId);
  field.value = text;
  field.focus();
  field.dispatchEvent(new Event('input', { bubbles: true }));
}

// ============================================================================
// 9. UTILITY HELPERS
// ============================================================================

function comparePublicBytes(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function getElement(id) {
  return document.getElementById(id);
}

function getOutputText(id) {
  return id === 'sasFingerprint' ? getElement(id).textContent : getValue(id);
}

function getValue(id) {
  const el = getElement(id);
  return el ? (el.value || el.textContent || '') : '';
}

function updateOutputCount(id) {
  const counter = document.querySelector(`[data-character-count-for="${id}"]`);
  const el = getElement(id);
  if (counter && el) {
    counter.dataset.i18nTitle = el.dataset.lengthKind === 'secret'
      ? 'encodingCapacityDescription' : 'decodedLengthDescription';
    counter.title = t(counter.dataset.i18nTitle);
    const count = el.value.length;
    const characters = t(count === 1 ? 'characterCountOne' : 'characterCount', { count });
    if (el.dataset.lengthKind === 'base64') {
      let bytes;
      try {
        bytes = CryptoAPI.decodeBase64(el.value.replace(/\s+/g, '')).length;
      } catch (error) {
        if (!(error instanceof DOMException) || error.name !== 'InvalidCharacterError') throw error;
        counter.textContent = t('invalidBase64Length', { characters });
        return;
      }
      counter.textContent = t('base64Length', {
        characters, bytes: t(bytes === 1 ? 'byteCountOne' : 'byteCount', { count: bytes }),
      });
    } else if (el.dataset.lengthKind === 'secret') {
      const mapping = getElement('alphabetSelect').value;
      if (!Object.hasOwn(ALPHABETS, mapping)) {
        counter.textContent = t('invalidEncodingLength', { characters });
        return;
      }
      const exact = count === 0 || mapping === 'hex' || mapping === 'base64url';
      const bits = count * Math.log2(ALPHABETS[mapping].length);
      counter.textContent = t('secretLength', {
        characters, bytes: `${exact ? '' : '~'}${t(bits === 8 ? 'byteCountOne' : 'byteCount', {
          count: new Intl.NumberFormat(language, { maximumFractionDigits: 1 }).format(bits / 8),
        })}`,
      });
      if (!exact) {
        counter.dataset.i18nTitle = 'approximateCapacityDescription';
        counter.title = t(counter.dataset.i18nTitle);
      }
    } else {
      throw new Error(`Unknown field length kind: ${id}`);
    }
  }
}

function updateFieldDescriptions() {
  document.querySelectorAll('[data-algorithm-selection-for]').forEach((el) => {
    el.textContent = getElement(el.dataset.algorithmSelectionFor).selectedOptions[0]?.textContent ?? '';
  });
  const selector = getElement('alphabetSelect');
  const valid = Object.hasOwn(ALPHABETS, selector.value);
  const mapping = valid ? selector.selectedOptions[0].textContent.split(' · ')[0] : '';
  document.querySelectorAll('[data-secret-description-for]').forEach((el) => {
    const preview = el.dataset.secretDescriptionFor === 'secretPreview';
    el.textContent = valid
      ? t(preview ? 'previewDataDescription' : 'secretDataDescription',
        { mapping, kdf: getElement('kdfSelect').value })
      : t(preview ? 'invalidPreviewDataDescription' : 'invalidSecretDataDescription');
  });
  const previewNotice = getElement('previewNotice');
  previewNotice.textContent = t(valid ? 'previewNotice' : 'invalidPreviewNotice', { mapping });
  getElement('previewSecretLabel').closest('label').title = previewNotice.textContent;
  document.querySelectorAll('[data-selected-pq]').forEach((el) => { el.textContent = getElement('pqSelect').value; });
  document.querySelectorAll('[data-selected-classical]').forEach((el) => { el.textContent = getElement('classicalSelect').value; });
  const ciphertextDescription = `${getElement('pqSelect').value}${CryptoAPI.ClassicalKeyExchange.isRSA(getElement('classicalSelect').value) ? ` + ${getElement('classicalSelect').value}` : ''} · Base64`;
  for (const [id, text] of [
    ['myPublicKeyPQOut', `${getElement('pqSelect').value} · Base64`],
    ['myPublicKeyXOut', `${getElement('classicalSelect').value} · Base64`],
    ['myCiphertextOut', ciphertextDescription],
    ['peerCiphertextIn', ciphertextDescription],
  ]) {
    getElement(id).closest('[data-control]').querySelector('.field-description').textContent = text;
  }
}

function updateOutputCounts() {
  document.querySelectorAll('[data-character-count-for]').forEach((counter) => {
    updateOutputCount(counter.dataset.characterCountFor);
  });
}

function displayElement(id, value) {
  const el = getElement(id);
  if (el) {
    el.value = value;
    updateOutputFieldHeight(el);
    updateOutputCount(id);
  }
}

function clearElementById(id) {
  const el = getElement(id);
  if (el) {
    el.value = '';
    updateOutputFieldHeight(el);
    delete el.dataset.encodedBits;
    updateOutputCount(id);
  }
}

async function copyText(elementId, btn) {
  const el = getElement(elementId);
  if (!el) return;
  const step = btn.closest('[data-phase]');
  const stepId = Number(step.dataset.phase);
  const hintId = `copy-error-${elementId}`;
  if (!getElement(hintId)) {
    const notice = document.createElement('div');
    notice.id = hintId;
    notice.dataset.notice = 'error';
    notice.dataset.copyErrorPhase = String(stepId);
    notice.hidden = true;
    step.closest('.step-item').querySelector('[data-notice-group="error"] .notice-items').append(notice);
    initializeNotice(notice);
  }
  if (elementId === 'sasFingerprint' && !isSASReady()) {
    showErrorBox(hintId, localizedError('sasNotReady'));
    return;
  }
  const text = getOutputText(elementId);
  if (!text) {
    showErrorBox(hintId, localizedError('copyEmpty'));
    return;
  }
  const generation = resetGeneration;
  const transferAttempt = markTransferAttempt(elementId);
  try {
    await navigator.clipboard.writeText(text);
  } catch (err) {
    if (generation !== resetGeneration) return;
    console.error('Error copying content:', err);
    showErrorBox(hintId, localizedError('clipboardFailed'));
    return;
  }
  if (generation !== resetGeneration) return;
  markTransferSuccess(elementId, text, 'Copied', transferAttempt);
  if (['clipboardFailed', 'copyEmpty', 'sasNotReady'].includes(localizedErrors.get(hintId)?.translationKey)) {
    hideErrorBox(hintId);
  }
  showCopyFeedback(btn);
}

function clearCopyFeedback(btn) {
  if (!btn) return;
  clearTimeout(copyFeedbackTimers.get(btn));
  copyFeedbackTimers.delete(btn);
  delete btn.dataset.copyFeedback;
}

function showCopyFeedback(btn) {
  if (!btn) return;
  clearCopyFeedback(btn);
  btn.dataset.copyFeedback = 'true';
  const timer = setTimeout(() => {
    delete btn.dataset.copyFeedback;
    copyFeedbackTimers.delete(btn);
  }, 1200);
  copyFeedbackTimers.set(btn, timer);
}

function localizedError(key, params = {}) {
  const error = new Error(t(key, params));
  error.translationKey = key;
  error.translationParams = params;
  return error;
}

function renderErrorBox(id) {
  const error = localizedErrors.get(id);
  const message = error.translationKey
    ? t(error.translationKey, error.translationParams)
    : t('noticeUnexpected', { message: error.message });
  const el = getElement(id);
  setNoticeKey(el, error.translationKey || 'noticeUnexpected');
  if (el.textContent !== message) el.textContent = message;
}

function showErrorBox(id, error, fieldIds = []) {
  const el = getElement(id);
  if (!el) throw new Error(`Unknown error notice: ${id}`);
  
  localizedErrors.set(id, error);
  renderErrorBox(id);
  el.classList.add('error');
  setNoticeVisible(id, true, fieldIds, error.translationParams);
}

function hideErrorBox(id) {
  const el = getElement(id);
  if (!el) throw new Error(`Unknown error notice: ${id}`);
  localizedErrors.delete(id);
  el.classList.remove('error');
  setNoticeVisible(id, false);
}

// ============================================================================
// 10. INITIALIZATION
// ============================================================================

document.addEventListener('DOMContentLoaded', () => {
  console.log("🚀 PQ-KEM Key Exchange initialized");
  initializeControls(
    { processPeerBundle, processPeerCiphertext },
    { language: setLanguage, format: updateCharacterMapping },
    copyText,
    resetFromStep,
    { ciphertext: resetCiphertextStep }
  );
  initializeNotices();
  const characterCount = getElement('maxLength');
  characterCount.value = '64';
  characterCount.addEventListener('beforeinput', (event) => {
    if (event.data && /^0+$/.test(event.data) && characterCount.value === '') {
      event.preventDefault();
      updateCharacterCount();
    }
  });
  document.querySelectorAll('#step-1 textarea, #step-2 textarea, #step-3 textarea')
    .forEach((el) => { el.value = ''; });
  updateOutputCounts();
  
  // Setup entropy collection
  setupEntropyListeners();
  
  // Initial UI update
  updateStepUI();
  setLanguage(getElement('languageSelect').value);
  setNoticeVisible('localLinkNotice', location.protocol === 'file:');
  const linkLocked = applyOptionsFromUrl();
  initialOptions = {
    mapping: getElement('alphabetSelect').value,
    length: getElement('maxLength').value,
    classical: getElement('classicalSelect').value,
    pq: getElement('pqSelect').value,
    kdf: getElement('kdfSelect').value,
    invalidLink: localizedErrors.get('options-hint')?.translationKey === 'invalidOptionsLink',
    linkLocked,
  };
  if (linkLocked) {
    const resetButton = getElement('resetOptionsButton');
    resetButton.disabled = true;
    resetButton.dataset.i18nTitle = 'resetOptionsFixedByLink';
    resetButton.dataset.i18nAriaLabel = 'resetOptionsFixedByLink';
    resetButton.title = t('resetOptionsFixedByLink');
    resetButton.setAttribute('aria-label', t('resetOptionsFixedByLink'));
    startExchange();
  } else if (!localizedErrors.has('options-hint')) {
    refreshOptionsPreview();
  }
  updatePreviewStatus();
  
  console.log("✓ Ready for key exchange");
});
