const NOTICE_ORDER = ['success', 'error', 'info', 'warning'];
const NOTICE_FIELD_PRIORITY = ['error', 'warning', 'info', 'success'];
const NOTICE_ICONS = {
  success: '<circle cx="12" cy="12" r="9"/><path d="m8 12 2.7 2.7L16.5 9"/>',
  error: '<path d="M8 3h8l5 5v8l-5 5H8l-5-5V8Z"/><path d="m9 9 6 6m0-6-6 6"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/>',
  warning: '<path d="M12 3 2.5 20h19Z"/><path d="M12 9v5m0 3h.01"/>',
};
const NOTICE_STEPS = [
  { id: 'step-0', title: 'exchangeOptions' },
  { id: 'step-1', title: 'step1Title' },
  { id: 'step-2', title: 'step3Title' },
  { id: 'step-3', title: 'completionTitle' },
];
const STEP_SUCCESS_NOTICES = {
  'step-0': [['optionsLinkCopied', 'optionsLinkShared']],
  'step-1': [['ownBundleFixed', 'ownBundleCopied', 'ownBundleShared'], ['peerBundleFormatValid']],
  'step-2': [['ownCiphertextCopied', 'ownCiphertextShared'], ['peerCiphertextFormatValid']],
};
const NOTICE_DEFINITIONS = {
  invalidFormatOptions: { kind: 'error', steps: ['step-0'] },
  invalidOptionsLink: { kind: 'error', steps: ['step-0'] },
  previewFailed: { kind: 'error', steps: ['step-0'] },
  clipboardFailed: { kind: 'error', steps: ['step-0', 'step-1', 'step-2', 'step-3'] },
  clipboardReadFailed: {
    kind: 'error', steps: ['step-1', 'step-2'],
    sampleParams: { reason: 'NotAllowedError: Clipboard access was denied.' },
  },
  optionsChanged: { kind: 'error', steps: ['step-0'] },
  sharingFailed: {
    kind: 'error', steps: ['step-0', 'step-1', 'step-2', 'step-3'],
    sampleParams: { reason: 'InvalidStateError: A previous share is still pending.' },
  },
  localLinkNotice: { kind: 'warning', steps: ['step-0'] },
  hintShareOptions: { kind: 'info', steps: ['step-0'] },
  hintCopyOptions: { kind: 'info', steps: ['step-0'] },
  optionsLinkCopied: { kind: 'success', steps: ['step-0'] },
  optionsLinkShared: { kind: 'success', steps: ['step-0'] },
  keyNotReady: { kind: 'error', steps: ['step-1'] },
  peerKeyRequired: { kind: 'error', steps: ['step-1'] },
  invalidBundleFormat: { kind: 'error', steps: ['step-1'] },
  configurationMismatch: { kind: 'error', steps: ['step-1'] },
  ciphertextGenerationError: { kind: 'error', steps: ['step-1', 'step-2'] },
  copyEmpty: { kind: 'error', steps: ['step-1', 'step-2', 'step-3'] },
  noticeUnexpected: {
    kind: 'error', steps: ['step-1', 'step-2'],
    sampleParams: { message: 'Testfehler / Test failure: Example technical diagnostic message.' },
  },
  hintWaitKey: { kind: 'info', steps: ['step-1'] },
  hintSendBundleValidated: { kind: 'info', steps: ['step-1'] },
  hintShareBundle: { kind: 'info', steps: ['step-1'] },
  ownBundleFixed: { kind: 'success', steps: ['step-1'] },
  ownBundleCopied: { kind: 'success', steps: ['step-1'] },
  ownBundleShared: { kind: 'success', steps: ['step-1'] },
  peerBundleFormatValid: { kind: 'success', steps: ['step-1'] },
  identicalPublicBundles: { kind: 'warning', steps: ['step-1'] },
  ciphertextNotReady: { kind: 'error', steps: ['step-2'] },
  peerCiphertextRequired: { kind: 'error', steps: ['step-2'] },
  invalidCiphertextFormat: { kind: 'error', steps: ['step-2'] },
  outputSamplingFailed: { kind: 'error', steps: ['step-2'] },
  invalidCiphertextLength: {
    kind: 'error', steps: ['step-2'], sampleParams: { actual: 1567, expected: 1568 },
  },
  hintWaitCiphertext: { kind: 'info', steps: ['step-2'] },
  hintSendCiphertext: { kind: 'info', steps: ['step-2'] },
  hintShareCiphertext: { kind: 'info', steps: ['step-2'] },
  ownCiphertextCopied: { kind: 'success', steps: ['step-2'] },
  ownCiphertextShared: { kind: 'success', steps: ['step-2'] },
  peerCiphertextFormatValid: { kind: 'success', steps: ['step-2'] },
  identicalCiphertexts: { kind: 'warning', steps: ['step-2'] },
  sasNotice: { kind: 'info', steps: ['step-3'] },
  sasNotReady: { kind: 'error', steps: ['step-3'] },
};
const noticeParameters = new WeakMap();

function getNoticeDefinition(key) {
  if (!Object.hasOwn(NOTICE_DEFINITIONS, key)) throw new Error(`Unregistered notice: ${key}`);
  return NOTICE_DEFINITIONS[key];
}

function validateNoticeDefinitions() {
  const stepIds = new Set(NOTICE_STEPS.map((step) => step.id));
  for (const [key, definition] of Object.entries(NOTICE_DEFINITIONS)) {
    if (!definition || !NOTICE_ORDER.includes(definition.kind) ||
        !Array.isArray(definition.steps) || !definition.steps.length ||
        definition.steps.some((id) => !stepIds.has(id)) ||
        new Set(definition.steps).size !== definition.steps.length) {
      throw new Error(`Invalid notice definition: ${key}`);
    }
    for (const [lang, strings] of Object.entries(translations)) {
      for (const textKey of [key, `${key}Short`]) {
        if (!Object.hasOwn(strings, textKey)) throw new Error(`Missing notice translation: ${lang}.${textKey}`);
        for (const [, param] of strings[textKey].matchAll(/\{(\w+)\}/g)) {
          if (!Object.hasOwn(definition.sampleParams || {}, param)) {
            throw new Error(`Missing notice sample parameter: ${key}.${param}`);
          }
        }
      }
    }
  }
  for (const strings of Object.values(translations)) {
    Object.keys(strings).filter((key) => key.endsWith('Short'))
      .forEach((key) => getNoticeDefinition(key.slice(0, -5)));
  }
}

function setNoticeKey(message, key) {
  const definition = getNoticeDefinition(key);
  const step = message.closest('.step-item');
  const stepId = step?.dataset.noticeStep || step?.id;
  if (!definition.steps.includes(stepId)) throw new Error(`Notice ${key} is not allowed in ${stepId}`);
  if (message.dataset.noticeKey !== key) message.dataset.noticeKey = key;
  if (message.dataset.notice !== definition.kind) message.dataset.notice = definition.kind;
  const box = message.closest('.notice');
  if (box) {
    const items = message.closest('.notice-stack')
      .querySelector(`[data-notice-group="${definition.kind}"] .notice-items`);
    if (!items) throw new Error(`Missing notice group: ${definition.kind}`);
    if (!box.classList.contains(definition.kind)) {
      box.classList.remove(...NOTICE_ORDER);
      box.classList.add(definition.kind);
    }
    if (box.parentElement !== items) items.append(box);
  }
}

function initializeNotices() {
  validateNoticeDefinitions();
  document.querySelectorAll('.notice-stack').forEach((stack) => {
    const messages = [...stack.children];
    messages.forEach((message) => {
      const key = message.dataset.noticeKey || message.dataset.i18n;
      if (key) setNoticeKey(message, key);
    });
    if (messages.some((message) => !message.id || !NOTICE_ORDER.includes(message.dataset.notice))) {
      throw new Error('Invalid notice configuration');
    }
    NOTICE_ORDER.forEach((kind) => {
      const group = document.createElement('div');
      group.dataset.noticeGroup = kind;
      group.setAttribute('role', kind === 'error' ? 'alert' : 'status');
      const items = document.createElement('div');
      items.className = 'notice-items';
      items.append(...messages.filter((message) => message.dataset.notice === kind));
      group.append(items);
      stack.append(group);
      items.querySelectorAll('[data-notice]').forEach(initializeNotice);
    });
  });
  refreshNotices();
}

function initializeNotice(message) {
  if (message.closest('.notice')) return;
  const box = document.createElement('details');
  box.classList.add('notice', message.dataset.notice);
  box.hidden = true;
  box.innerHTML = '<summary><svg class="notice-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"></svg><span class="notice-heading"></span><span class="notice-short"></span></summary><div class="notice-body"></div>';
  message.replaceWith(box);
  box.querySelector('.notice-body').append(message);
  box.addEventListener('click', (event) => {
    if (event.target.closest('summary, button, a, input, select, textarea, [tabindex]')) return;
    box.open = !box.open;
  });
}

function refreshNotices() {
  document.querySelectorAll('.notice-stack [data-notice]').forEach((message) => {
    const key = message.dataset.noticeKey || message.dataset.i18n;
    if (key) setNoticeKey(message, key);
  });
  document.querySelectorAll('[data-notice-group]').forEach((group) => {
    const messages = [...group.querySelectorAll('[data-notice]')];
    messages.forEach((message) => {
      const box = message.closest('.notice');
      box.hidden = message.hidden ||
        (message.hasAttribute('data-explanation') && !document.getElementById('show-explanations')?.checked);
      if (box.hidden) box.open = false;
      const kind = message.dataset.notice;
      const icon = box.querySelector('.notice-icon');
      if (icon.dataset.noticeKind !== kind) {
        icon.innerHTML = NOTICE_ICONS[kind];
        icon.dataset.noticeKind = kind;
      }
      const heading = box.querySelector('.notice-heading');
      const title = t(`notice${kind[0].toUpperCase()}${kind.slice(1)}One`);
      if (heading.textContent !== title) heading.textContent = title;
      const key = message.dataset.noticeKey || message.dataset.i18n;
      const shortText = key
        ? t(`${key}Short`, noticeParameters.get(message) || {}) : message.textContent;
      const short = box.querySelector('.notice-short');
      if (short.textContent !== shortText) short.textContent = shortText;
    });
    const count = messages.filter((message) => !message.closest('.notice').hidden).length;
    const hidden = count === 0;
    if (group.hidden !== hidden) group.hidden = hidden;
  });
  document.querySelectorAll('.step-item').forEach((step) => {
    const succeeded = STEP_SUCCESS_NOTICES[step.id]?.every((alternatives) =>
      alternatives.some((key) => step.querySelector(`[data-notice-key="${key}"]:not([hidden])`)));
    step.classList.toggle('completed', step.dataset.phaseCompleted === 'true' || !!succeeded);
    step.classList.toggle('has-error', !!step.querySelector('[data-notice-group="error"]:not([hidden])'));
  });

  const notices = [...document.querySelectorAll('.notice-items [data-notice]')];
  const noticeIds = new Set(notices.map((notice) => notice.id));
  document.querySelectorAll('input[id], textarea[id], select[id]').forEach((field) => {
    const related = notices.filter((notice) => !notice.hidden &&
      (notice.dataset.noticeFields || '').split(' ').includes(field.id));
    const level = NOTICE_FIELD_PRIORITY.find((kind) => related.some((notice) => notice.dataset.notice === kind));
    if (level && field.dataset.noticeLevel !== level) field.dataset.noticeLevel = level;
    else if (!level) delete field.dataset.noticeLevel;
    if (level === 'error') {
      if (field.getAttribute('aria-invalid') !== 'true') field.setAttribute('aria-invalid', 'true');
      field.dataset.noticeInvalid = 'true';
    } else if (field.dataset.noticeInvalid) {
      field.removeAttribute('aria-invalid');
      delete field.dataset.noticeInvalid;
    }
    const descriptions = (field.getAttribute('aria-describedby') || '').split(/\s+/)
      .filter((id) => id && !noticeIds.has(id));
    descriptions.push(...related.map((notice) => notice.id));
    if (descriptions.length) {
      const description = descriptions.join(' ');
      if (field.getAttribute('aria-describedby') !== description) field.setAttribute('aria-describedby', description);
    } else {
      field.removeAttribute('aria-describedby');
    }
  });
}

function setNoticeVisible(id, visible, fieldIds = [], params = {}) {
  const notice = document.getElementById(id);
  if (!notice || !NOTICE_ORDER.includes(notice.dataset.notice) ||
      !notice.closest(`[data-notice-group="${notice.dataset.notice}"]`)) {
    throw new Error(`Unknown notice: ${id}`);
  }
  initializeNotice(notice);
  if (visible && fieldIds.some((fieldId) => !document.getElementById(fieldId)?.matches('input, textarea, select'))) {
    throw new Error(`Invalid notice field: ${id}`);
  }
  noticeParameters.set(notice, params);
  const fields = visible ? fieldIds.join(' ') : '';
  notice.hidden = !visible;
  notice.dataset.noticeFields = fields;
  refreshNotices();
}
