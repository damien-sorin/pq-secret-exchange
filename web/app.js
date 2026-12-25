/**
 * PQ-KEM Key Exchange - Application Logic
 * 
 * This file contains all business logic and UI handlers
 * Uses the crypto-agile API layer (CryptoAPI) for cryptographic operations
 */

// ============================================================================
// 1. APPLICATION STATE
// ============================================================================

// Internal phases are grouped into three visible steps.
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
    sasDigest: null,
  },
  ciphertextReady: false,
  
  // UI state
  locks: {
    publicKeyLocked: false,
    ciphertextLocked: false,
  }
};

// Entropy pool for all randomness
const entropyPool = new CryptoAPI.EntropyPool();
const localizedErrors = new Map();
const hintTimers = new Map();
const copyFeedbackTimers = new WeakMap();
let resetGeneration = 0;
let peerBundleAttempt = 0;
let validatedPeerBundleValue = null;
let peerBundleGenerating = false;
let peerCiphertextAttempt = 0;
let validatedPeerCiphertextValue = null;
let peerCiphertextComputing = false;
let optionsShareAttempt = 0;
let publicBundleShareAttempt = 0;
let optionsSharingFailed = false;
let preparedShareFrame = null;
let activeShareFrame = null;
let useIsolatedSharing = false;
let initialOptions;
let lengthManuallyChosen = false;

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
    el.textContent = t(el.dataset.i18n, { secretBytes: CryptoAPI.SHARED_SECRET_BYTES });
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
  focusFirstStepInput({ preventScroll: previousStep !== activeStep.id });
  if (previousStep !== activeStep.id) {
    activeStep.scrollIntoView({
      behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
      block: 'start',
    });
  }
}

function focusFirstStepInput(options) {
  const content = document.querySelector('.step-item.active');
  const fields = content.querySelectorAll(
    'input:not([type="hidden"]):not([readonly]):not(:disabled), ' +
    'textarea:not([readonly]):not(:disabled), select:not(:disabled)'
  );
  const firstVisibleField = [...fields].find((field) => field.getClientRects().length > 0);
  if (firstVisibleField) firstVisibleField.focus(options);
}

/**
 * Update UI to reflect current step state
 */
function updateStepUI() {
  const hasPartnerBundle = getElement('peerPublicBundleIn').readOnly;
  const visibleStep = appState.currentStep === 0 ? 0
    : appState.currentStep > 3 || (appState.currentStep === 3 && hasPartnerBundle) ? 2 : 1;
  const completed = [appState.completed.has(0), visibleStep === 2, appState.completed.has(5)];
  [0, 1, 2].forEach((id) => {
    const el = getElement(`step-${id}`);
    const isActive = visibleStep === id;
    const isCompleted = completed[id];
    el.classList.remove('active', 'completed');
    if (isActive) el.classList.add('active');
    if (isCompleted) el.classList.add('completed');
    el.setAttribute('data-expanded', isActive);
    const toggle = el.querySelector('.step-header[aria-expanded]');
    if (toggle) toggle.setAttribute('aria-expanded', String(isActive));
  });
  document.querySelectorAll('.step-controls[data-phase]').forEach((controls) => {
    const phase = Number(controls.dataset.phase);
    controls.disabled = phase > appState.currentStep ||
      (controls.closest('#step-2') && visibleStep !== 2);
  });
  [2, 4, 5].forEach((phase) => {
    getElement(`step${phase}-content`).hidden = phase > appState.currentStep;
  });
  STEPS.forEach((step) => updateHintUI(step.id));
  updatePeerBundleActionUI();
  updatePeerCiphertextActionUI();
  getElement('optionsFields').disabled = appState.completed.has(0);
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
  appState.secrets.pq = null;
  appState.secrets.classical = null;
  clearElementById('myCiphertextOut');
  hideErrorBox('ciphertext-hint-box');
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
  resetGeneration++;
  if (fromStep <= 3) peerBundleAttempt++;
  if (fromStep <= 3) peerBundleGenerating = false;
  peerCiphertextAttempt++;
  // Reset in reverse order (from last to current)
  for (let i = STEPS.length - 1; i >= fromStep; i--) {
    resetStepContent(i);
  }

  const hints = { 0: '', 1: '', 2: '', 3: 'hintWaitKey', 4: '', 5: 'hintWaitCiphertext' };
  goToStep(fromStep, hints[fromStep]);
  
  if (fromStep === 0) {
    if (initialOptions.invalidLink) {
      clearElementById('secretPreview');
      showErrorBox('options-hint', localizedError('invalidOptionsLink'), ['alphabetSelect']);
    } else {
      updateFormatOptions();
    }
  }
  if (fromStep === 1) {
    initMyKeys();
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
      hideErrorBox('options-hint');
      hideErrorBox('options-copy-hint');
      hideErrorBox('options-share-hint');
      getElement('alphabetSelect').value = initialOptions.mapping;
      getElement('maxLength').value = initialOptions.length;
      lengthManuallyChosen = initialOptions.lengthManuallyChosen;
      updateCharacterCountBounds();
      break;

    case 1:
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
      hideErrorBox('ciphertext-hint-box');
      
      updateCiphertextActionUI();
      break;
      
    case 4:
      hideErrorBox('step4-hint-box');
      break;

    case 5:
      appState.secrets.pqFromPeer = null;
      appState.secrets.final = null;
      appState.secrets.rawPassword = null;
      appState.secrets.sasDigest = null;
      
      const peerCiphertextInput = getElement('peerCiphertextIn');
      validatedPeerCiphertextValue = null;
      peerCiphertextComputing = false;
      peerCiphertextInput.value = '';
      updateOutputCount(peerCiphertextInput.id);
      peerCiphertextInput.readOnly = false;
      peerCiphertextInput.removeAttribute('aria-invalid');
      clearElementById('finalPasswordOut');
      clearSASFingerprint();
      hideErrorBox('step5-hint-box');
      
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

  if (bytes.length !== 1568 + 32 + 32) {
    throw localizedError('invalidBundleFormat');
  }
  return {
    pqPublicKey: bytes.slice(0, 1568),
    classicalPublicKey: bytes.slice(1568, 1600),
    nonce: bytes.slice(1600),
  };
}

/**
 * Initialize local keys (PQ + Classical + Nonce)
 * @param {boolean} regenerate - Whether this is a live regeneration
 */
async function initMyKeys(regenerate = false) {
  if (appState.locks.publicKeyLocked && regenerate) {
    return; // Don't regenerate if locked
  }
  
  try {
    // Generate both PQ and classical keys
    const pqKeypair = CryptoAPI.PostQuantumKEM.keygen(entropyPool);
    const classicalKeypair = CryptoAPI.ClassicalECDH.keygen(entropyPool);
    const nonce = CryptoAPI.generateSeed("my-nonce", 32, entropyPool);
    
    // Store in state
    appState.keys.pq = {
      pk: pqKeypair.publicKey,
      sk: pqKeypair.secretKey
    };
    appState.keys.classical = {
      pk: classicalKeypair.publicKey,
      sk: classicalKeypair.secretKey
    };
    appState.keys.nonce = nonce;
    
    // Create public bundle (all things peer needs)
    appState.keys.publicBundle = CryptoAPI.concatBytes(
      pqKeypair.publicKey,
      classicalKeypair.publicKey,
      nonce
    );
    
    // Display in UI
    displayElement('myPublicKeyPQOut', CryptoAPI.encodeBase64(pqKeypair.publicKey));
    displayElement('myPublicKeyXOut', CryptoAPI.encodeBase64(classicalKeypair.publicKey));
    displayElement('myNonceOut', CryptoAPI.encodeBase64(nonce));
    const publicBundle = CryptoAPI.encodeBase64(appState.keys.publicBundle);
    displayElement('myPublicBundleOut', publicBundle);
    
    hideErrorBox('step1-hint-box');
    if (validatedPeerBundleValue !== null && getElement('peerPublicBundleIn').readOnly &&
        !appState.locks.publicKeyLocked) {
      lockPublicKey();
      showStepHint(2, 'hintSendBundleValidated');
    }
    updateKeyStatusUI();
    updatePeerBundleActionUI();
    updateHintUI(1);
    console.log("✓ Keys generated successfully");
  } catch (err) {
    console.error("Error generating keys:", err);
    showErrorBox('step1-hint-box', err);
    updateKeyStatusUI();
    updatePeerBundleActionUI();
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
      focusFirstStepInput();
    }
    return;
  }
  appState.completed.add(1);
  goToStep(2, 'hintSendBundle');
}

/**
 * Update UI status indicator for key lock
 */
function updateKeyStatusUI() {
  const statusEl = getElement('keyStatus');
  if (!statusEl) return;
  const ready = !!appState.keys.publicBundle && !!getValue('myPublicBundleOut');
  getElement('lockPublicKeyButton').disabled = appState.locks.publicKeyLocked || !ready;
  getElement('lockPublicKeyButton').classList.toggle('ghost', appState.locks.publicKeyLocked);
  getElement('generateSecretButton').classList.toggle('ghost', !appState.locks.publicKeyLocked);
  getElement('copyPublicBundleButton').disabled = !appState.locks.publicKeyLocked || !ready;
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
}

// ============================================================================
// 4. STEP 3: CIPHERTEXT GENERATION
// ============================================================================

function clearGeneratedCiphertextState() {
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
    if (err?.translationKey !== 'peerKeyRequired' && err?.translationKey !== 'invalidBundleFormat') {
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
    appState.peer.bundle = CryptoAPI.concatBytes(pqPublicKey, classicalPublicKey, nonce);
    appState.peer.pqPk = pqPublicKey;
    appState.peer.classicalPk = classicalPublicKey;
    appState.peer.nonce = nonce;
    validatedPeerBundleValue = field.value;
    field.readOnly = true;
    hideErrorBox('step3-hint-box');
    if (appState.keys.publicBundle && !appState.locks.publicKeyLocked) lockPublicKey();
    if (appState.locks.publicKeyLocked) showStepHint(2, 'hintSendBundleValidated');
    showStepHint(3, 'peerBundleFormatValid', 2000);
  }
  updateCiphertextActionUI();
  updatePeerBundleActionUI();
}

function updatePeerBundleActionUI() {
  const field = getElement('peerPublicBundleIn');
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
  clearStepHint(3);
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
    clearStepHint(3);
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
  
  try {
    // Create ciphertext using peer's public key
    const encResult = CryptoAPI.PostQuantumKEM.encapsulate(
      appState.peer.pqPk,
      entropyPool
    );
    
    // Compute X25519 shared secret with peer
    const xSecretResult = CryptoAPI.ClassicalECDH.computeSharedSecret(
      appState.keys.classical.sk,
      appState.peer.classicalPk
    );
    
    // Store ciphertext and prepare for peer
    const myCtToPeer = encResult.ciphertext;
    const encodedCiphertext = CryptoAPI.encodeBase64(myCtToPeer);
    appState.secrets.pq = encResult.sharedSecret;
    appState.secrets.classical = xSecretResult.sharedSecret;
    displayElement('myCiphertextOut', encodedCiphertext);
    appState.ciphertextReady = true;
    
    console.log("✓ Ciphertext generated");
    updateCiphertextActionUI();
    return true;
  } catch (err) {
    console.error("Error generating ciphertext:", err);
    appState.ciphertextReady = false;
    showErrorBox('ciphertext-hint-box', localizedError('ciphertextGenerationError'));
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
      focusFirstStepInput();
    }
    return;
  }
  appState.locks.ciphertextLocked = true;
  appState.completed.add(3);
  updateCiphertextActionUI();
  updateStepUI();
  
  goToStep(4, 'hintSendCiphertext');
}

/**
 * Update ciphertext actions
 */
function updateCiphertextActionUI() {
  const copyButton = getElement('copyCiphertextButton');
  copyButton.disabled = !appState.locks.ciphertextLocked || !appState.ciphertextReady;
  getElement('lockCiphertextButton').disabled = appState.locks.ciphertextLocked || !appState.ciphertextReady;
  updatePeerCiphertextActionUI();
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
    if (ciphertext.length !== 1568) {
      throw localizedError('invalidCiphertextLength', { actual: ciphertext.length, expected: 1568 });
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
    showStepHint(5, 'peerCiphertextFormatValid', 2000);
    if (appState.ciphertextReady) {
      computeSharedSecret();
      return;
    }
  }
  updatePeerCiphertextActionUI();
}

function updatePeerCiphertextActionUI() {
  const field = getElement('peerCiphertextIn');
  const button = getElement('computeSharedSecretButton');
  button.hidden = validatedPeerCiphertextValue !== field.value || !localizedErrors.has('step5-hint-box');
  button.disabled = !appState.ciphertextReady ||
    validatedPeerCiphertextValue !== field.value || field.readOnly || peerCiphertextComputing;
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
  clearStepHint(5);
  updatePeerCiphertextActionUI();
  try {
    // Decapsulate to recover peer's shared secret
    const decResult = CryptoAPI.PostQuantumKEM.decapsulate(
      peerCtToMe,
      appState.keys.pq.sk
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
    const finalSecret = await CryptoAPI.deriveHybridSecret({
      pqSharedSecretA: ssPqA,
      pqSharedSecretB: ssPqB,
      classicalSharedSecret: appState.secrets.classical,
      nonceA: localFirst ? appState.keys.nonce : appState.peer.nonce,
      nonceB: localFirst ? appState.peer.nonce : appState.keys.nonce,
      publicBundleA: localFirst ? appState.keys.publicBundle : appState.peer.bundle,
      publicBundleB: localFirst ? appState.peer.bundle : appState.keys.publicBundle,
      ciphertextA: localFirst ? peerCtToMe : myCiphertext,
      ciphertextB: localFirst ? myCiphertext : peerCtToMe
    });
    
    if (attempt !== peerCiphertextAttempt || appState.currentStep < 4) return;
    const sasDigest = await deriveSASDigest(finalSecret);
    if (attempt !== peerCiphertextAttempt || appState.currentStep < 4) return;
    field.readOnly = true;
    appState.secrets.pqFromPeer = pqFromPeer;
    appState.secrets.final = finalSecret;
    appState.secrets.rawPassword = finalSecret;
    appState.secrets.sasDigest = sasDigest;
    
    // Mark step complete and display the result
    appState.completed.add(4);
    appState.completed.add(5);
    updateFormatOptions();
    goToStep(5);
    
    console.log("✓ Shared secret computed successfully");
  } catch (err) {
    if (attempt !== peerCiphertextAttempt) return;
    console.error("Error computing secret:", err);
    showErrorBox('step5-hint-box', err);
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
function displayPasswordOutput({ mapping, length }) {
  if (!appState.secrets.rawPassword) return;

  displaySecret('finalPasswordOut', appState.secrets.rawPassword, mapping, length);
  updateSASFingerprint();
}

// ============================================================================
// 6. STEP 5: DISPLAY & ENCODING
// ============================================================================

async function deriveSASDigest(secret) {
  const label = new TextEncoder().encode('PQ-KEM-SAS-v1');
  const digest = await crypto.subtle.digest('SHA-256', CryptoAPI.concatBytes(label, secret));
  return new Uint8Array(digest);
}

/**
 * Display the SAS fingerprint independently of the shared-secret mapping
 */
function updateSASFingerprint() {
  if (!appState.secrets.sasDigest) return;
  
  const sas = CryptoAPI.encodeToAlphabet(appState.secrets.sasDigest, 'abcdefghijklmnopqrstuvwxyz', 8);
  getElement('sasFingerprint').textContent = `${sas.slice(0, 4)}-${sas.slice(4)}`;
  setNoticeVisible('sasSection', true);
}

function clearSASFingerprint() {
  getElement('sasFingerprint').textContent = '____-____';
  setNoticeVisible('sasSection', false);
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
      crypto.getRandomValues(bytes);
      this.pool.absorb(bytes);
      this.timeoutHandle = setTimeout(sample, 500);
    };

    this.timeoutHandle = setTimeout(sample, 500);
  }

  reset() {
    this.pool.reset();
  }
}

// Global entropy collector instance
let entropyCollector = null;

/**
 * Update entropy counter UI
 */
function updateEntropyUI() {
  const countEl = getElement('entropyCount');
  if (countEl) {
    const count = entropyPool.getEventCount();
    countEl.textContent = t('entropyCount', { count });
    const pad = getElement('entropyPad');
    if (pad.dataset.collected) {
      pad.textContent = t('entropyCollected', { count });
    }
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
  entropyPool.addEventListener('change', updateEntropyUI);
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

function getDefaultCharacterCount(mapping) {
  if (!Object.hasOwn(ALPHABETS, mapping)) throw new Error(`Unsupported character mapping: ${mapping}`);
  const base = BigInt(ALPHABETS[mapping].length);
  let maximum = (1n << BigInt(CryptoAPI.SHARED_SECRET_BYTES * 8)) - 1n;
  let count = 0;
  do {
    count++;
    maximum /= base;
  } while (maximum > 0n);
  return count;
}

function updateCharacterCountBounds() {
  const field = getElement('maxLength');
  const mapping = getElement('alphabetSelect').value;
  if (Object.hasOwn(ALPHABETS, mapping)) {
    const max = getDefaultCharacterCount(mapping);
    field.max = String(max);
    field.title = t('characterCountRange', { max });
  } else {
    field.removeAttribute('max');
    field.title = '';
  }
}

function updateCharacterMapping() {
  const mapping = getElement('alphabetSelect').value;
  if (Object.hasOwn(ALPHABETS, mapping) &&
      (!lengthManuallyChosen || invalidFormatFields(mapping, getElement('maxLength').value).length)) {
    getElement('maxLength').value = String(getDefaultCharacterCount(mapping));
    lengthManuallyChosen = false;
  }
  updateCharacterCountBounds();
  return updateFormatOptions();
}

function updateCharacterCount() {
  const field = getElement('maxLength');
  lengthManuallyChosen = true;
  if (/^0+$/.test(field.value)) field.value = '';
  return updateFormatOptions();
}

function invalidFormatFields(mapping, lengthText) {
  const length = Number(lengthText);
  const fields = [];
  if (!Object.hasOwn(ALPHABETS, mapping)) fields.push('alphabetSelect');
  if (!/^[1-9]\d*$/.test(lengthText) || !Number.isSafeInteger(length) ||
      (Object.hasOwn(ALPHABETS, mapping) && length > getDefaultCharacterCount(mapping))) fields.push('maxLength');
  return fields;
}

function validateFormatOptions(mapping, lengthText) {
  if (invalidFormatFields(mapping, lengthText).length) {
    throw localizedError('invalidFormatOptions');
  }
  return { mapping, length: Number(lengthText) };
}

function getFormatOptions() {
  return validateFormatOptions(getElement('alphabetSelect').value, getElement('maxLength').value);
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
    return;
  }
  let bytes;
  try {
    bytes = crypto.getRandomValues(new Uint8Array(CryptoAPI.SHARED_SECRET_BYTES));
  } catch (error) {
    console.error('Error generating preview:', error);
    clearElementById('secretPreview');
    showErrorBox('options-hint', localizedError('previewFailed'));
    return;
  }
  displaySecret('secretPreview', bytes, options.mapping, options.length);
  if (localizedErrors.get('options-hint')?.translationKey === 'previewFailed') {
    hideErrorBox('options-hint');
  }
}

function updateFormatOptions() {
  updateCharacterCountBounds();
  updateFieldDescriptions();
  updateOutputCounts();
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
    return false;
  }
  hideErrorBox('options-hint');
  if (getElement('step-0').getAttribute('data-expanded') === 'true') refreshOptionsPreview();
  displayPasswordOutput(options);
  return true;
}

function applyOptionsFromUrl() {
  const params = new URLSearchParams(location.search);
  if (!params.has('mapping') && !params.has('length')) return false;
  try {
    if (params.getAll('mapping').length > 1 || params.getAll('length').length > 1) {
      throw localizedError('invalidFormatOptions');
    }
    const mapping = params.has('mapping') ? params.get('mapping') : getElement('alphabetSelect').value;
    const length = params.has('length') ? params.get('length')
      : Object.hasOwn(ALPHABETS, mapping) ? String(getDefaultCharacterCount(mapping)) : '';
    const options = validateFormatOptions(mapping, length);
    getElement('alphabetSelect').value = options.mapping;
    getElement('maxLength').value = String(options.length);
    lengthManuallyChosen = params.has('length');
    updateCharacterCountBounds();
    return params.has('mapping') && params.has('length');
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
  const linkReason = getShareRestriction({ url: location.href });
  const bundleReason = getShareRestriction({ text: getValue('myPublicBundleOut') || 'Public Bundle' });
  const linkButton = getElement('shareOptionsLinkButton');
  const canShareOptions = !linkReason && !optionsSharingFailed;
  linkButton.hidden = !canShareOptions;
  // Native sharing handles concurrency; its promise can outlive the dialog.
  linkButton.disabled = !canShareOptions;
  getElement('copyOptionsLinkButton').hidden = canShareOptions;
  const bundleButton = getElement('sharePublicBundleButton');
  bundleButton.hidden = !!bundleReason;
  bundleButton.disabled = !!bundleReason || !appState.locks.publicKeyLocked ||
    !appState.keys.publicBundle || !getValue('myPublicBundleOut');
  const reasons = new Set([linkReason, bundleReason].filter(Boolean));
  const explanation = getElement('sharingExplanation');
  explanation.hidden = !getElement('show-explanations').checked || reasons.size === 0;
  explanation.querySelectorAll('[data-sharing-reason]').forEach((paragraph) => {
    paragraph.hidden = !reasons.has(paragraph.dataset.sharingReason);
  });
  // Existing same-origin frames receive activation from the next trusted user click.
  if (!linkReason || !bundleReason) prepareShareContext();
  return canShareOptions;
}

function sharingError(error) {
  const reason = error instanceof Error || error instanceof DOMException
    ? `${error.name}: ${error.message}`
    : String(error);
  return localizedError('sharingFailed', { reason });
}

async function sharePublicBundle() {
  const text = getValue('myPublicBundleOut');
  if (!appState.locks.publicKeyLocked || !appState.keys.publicBundle || !text) {
    showErrorBox('public-bundle-share-hint', localizedError('keyNotReady'));
    return;
  }
  const reason = getShareRestriction({ text });
  if (reason) {
    console.warn('Cannot share public bundle:', t(reason));
    updateOptionsShareUI();
    return;
  }
  const generation = resetGeneration;
  const attempt = ++publicBundleShareAttempt;
  updateOptionsShareUI();
  hideErrorBox('public-bundle-share-hint');
  try {
    await shareNatively({ text });
  } catch (error) {
    if (generation !== resetGeneration || attempt !== publicBundleShareAttempt ||
        (error instanceof DOMException && error.name === 'AbortError')) return;
    console.error('Error sharing public bundle:', error);
    showErrorBox('public-bundle-share-hint', sharingError(error));
  } finally {
    updateOptionsShareUI();
  }
}

async function shareOptionsLink() {
  if (!updateOptionsShareUI() || !updateFormatOptions()) return;
  const options = getFormatOptions();
  const url = getOptionsLink(options);
  const generation = resetGeneration;
  const attempt = ++optionsShareAttempt;
  updateOptionsShareUI();
  hideErrorBox('options-share-hint');
  try {
    await shareNatively({ url });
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
  try {
    await navigator.clipboard.writeText(url);
  } catch (error) {
    console.error('Error copying options link:', error);
    showErrorBox('options-copy-hint', localizedError('clipboardFailed'));
    return;
  }
  const currentLength = getElement('maxLength').value;
  if (getElement('alphabetSelect').value !== options.mapping ||
      !/^\d+$/.test(currentLength) || Number(currentLength) !== options.length) {
    showErrorBox('options-copy-hint', localizedError('optionsChanged'));
    return;
  }
  hideErrorBox('options-copy-hint');
  showCopyFeedback(btn);
}

function formatSharedSecret(bytes, format, maxLength) {
  if (!Object.hasOwn(ALPHABETS, format)) {
    throw new Error(`Unsupported character mapping: ${format}`);
  }
  if (maxLength !== undefined && (!Number.isSafeInteger(maxLength) || maxLength < 1 ||
      maxLength > getDefaultCharacterCount(format))) {
    throw localizedError('invalidFormatOptions');
  }

  let encoded;
  if (format === 'hex') {
    encoded = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  } else if (format === 'base64url') {
    encoded = CryptoAPI.encodeBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  } else {
    const alphabet = ALPHABETS[format];
    const base = BigInt(alphabet.length);
    let value = 0n;
    for (const byte of bytes) value = (value << 8n) | BigInt(byte);
    encoded = '';
    while (value > 0n) {
      encoded = alphabet[Number(value % base)] + encoded;
      value /= base;
    }
    for (const byte of bytes) {
      if (byte !== 0) break;
      encoded = alphabet[0] + encoded;
    }
  }

  if (maxLength !== undefined && maxLength < encoded.length) {
    // The leading digits of a base-X number can have a smaller range.
    return format === 'hex' || format === 'base64url'
      ? encoded.slice(0, maxLength)
      : encoded.slice(-maxLength);
  }
  return encoded;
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

function getValue(id) {
  const el = getElement(id);
  return el ? (el.value || el.textContent || '') : '';
}

function displaySecret(id, bytes, mapping, length) {
  const full = formatSharedSecret(bytes, mapping);
  const encoded = formatSharedSecret(bytes, mapping, length);
  const field = getElement(id);
  if (encoded === full) field.dataset.encodedBits = String(bytes.length * 8);
  else delete field.dataset.encodedBits;
  displayElement(id, encoded);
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
      const exact = count === 0 || Object.hasOwn(el.dataset, 'encodedBits') ||
        mapping === 'hex' || mapping === 'base64url';
      const bits = Object.hasOwn(el.dataset, 'encodedBits')
        ? Number(el.dataset.encodedBits)
        : Math.min(CryptoAPI.SHARED_SECRET_BYTES * 8,
          count * Math.log2(ALPHABETS[mapping].length));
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
  const selector = getElement('alphabetSelect');
  const valid = Object.hasOwn(ALPHABETS, selector.value);
  const mapping = valid ? selector.selectedOptions[0].textContent.split(' · ')[0] : '';
  document.querySelectorAll('[data-secret-description-for]').forEach((el) => {
    const preview = el.dataset.secretDescriptionFor === 'secretPreview';
    el.textContent = valid
      ? t(preview ? 'previewDataDescription' : 'secretDataDescription',
        { mapping })
      : t(preview ? 'invalidPreviewDataDescription' : 'invalidSecretDataDescription');
  });
  const previewNotice = getElement('previewNotice');
  previewNotice.textContent = t(valid ? 'previewNotice' : 'invalidPreviewNotice', { mapping });
  getElement('previewSecretLabel').closest('label').title = previewNotice.textContent;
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
    updateOutputCount(id);
  }
}

function clearElementById(id) {
  const el = getElement(id);
  if (el) {
    el.value = '';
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
  if (!el.value) {
    showErrorBox(hintId, localizedError('copyEmpty'));
    return;
  }
  const generation = resetGeneration;
  try {
    await navigator.clipboard.writeText(el.value);
  } catch (err) {
    if (generation !== resetGeneration) return;
    console.error('Error copying content:', err);
    showErrorBox(hintId, localizedError('clipboardFailed'));
    return;
  }
  if (generation !== resetGeneration) return;
  if (['clipboardFailed', 'copyEmpty'].includes(localizedErrors.get(hintId)?.translationKey)) {
    hideErrorBox(hintId);
  }
  showCopyFeedback(btn);
}

function showCopyFeedback(btn) {
  if (!btn) return;
  clearTimeout(copyFeedbackTimers.get(btn));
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
  characterCount.value = String(getDefaultCharacterCount(getElement('alphabetSelect').value));
  characterCount.addEventListener('beforeinput', (event) => {
    if (event.data && /^0+$/.test(event.data) && characterCount.value === '') {
      event.preventDefault();
      updateCharacterCount();
    }
  });
  document.body.style.setProperty('--secret-hex-characters', String(CryptoAPI.SHARED_SECRET_BYTES * 2));
  document.querySelectorAll('#step-1 textarea, #step-2 textarea')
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
    lengthManuallyChosen,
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
  
  console.log("✓ Ready for key exchange");
});
