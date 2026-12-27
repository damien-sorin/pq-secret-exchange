const outputWidths = new WeakMap();
// Regenerated values of the same length keep their tallest height until the field is cleared or resized.
const retainedOutputLines = new WeakMap();
const outputResizeObserver = new ResizeObserver((entries) => {
  entries.forEach(({ target, contentRect }) => {
    if (outputWidths.get(target) === contentRect.width) return;
    outputWidths.set(target, contentRect.width);
    updateOutputFieldHeight(target);
  });
});

function updateOutputFieldHeight(field) {
  if (!(field instanceof HTMLTextAreaElement) || field.rows !== 1 ||
      !field.matches('[data-control="output"] textarea, [data-control="preview"] textarea') ||
      !field.getClientRects().length) return;

  const computed = getComputedStyle(field);
  const lineHeight = parseFloat(computed.lineHeight);
  const borders = parseFloat(computed.borderTopWidth) + parseFloat(computed.borderBottomWidth);
  const properties = ['height', 'min-height', 'max-height', 'padding-top', 'padding-bottom', 'field-sizing', 'overflow-y'];
  const saved = properties.map((name) => [name, field.style.getPropertyValue(name), field.style.getPropertyPriority(name)]);
  field.style.setProperty('height', '0');
  field.style.setProperty('min-height', '0');
  field.style.setProperty('max-height', 'none');
  field.style.setProperty('padding-top', '0');
  field.style.setProperty('padding-bottom', '0');
  field.style.setProperty('field-sizing', 'fixed');
  field.style.setProperty('overflow-y', 'hidden');
  let lines = Math.max(1, Math.round(field.scrollHeight / lineHeight));
  saved.forEach(([name, value, priority]) => {
    if (value) field.style.setProperty(name, value, priority);
    else field.style.removeProperty(name);
  });
  if (field.matches('[data-control="output"] textarea, [data-control="preview"] textarea') && field.value) {
    const width = field.offsetWidth;
    const length = field.value.length;
    const retained = retainedOutputLines.get(field);
    if (retained?.width === width && retained.length === length) lines = Math.max(lines, retained.lines);
    retainedOutputLines.set(field, { width, length, lines });
  } else {
    retainedOutputLines.delete(field);
  }

  if (lines === 1) {
    delete field.dataset.multilineOutput;
    field.style.removeProperty('--output-lines');
    field.style.removeProperty('--output-borders');
    return;
  }
  const unbounded = field.classList.contains('preview-output') || field.classList.contains('final-secret-output');
  field.style.setProperty('--output-lines', String(unbounded ? lines : Math.min(lines, 3)));
  field.style.setProperty('--output-borders', `${borders}px`);
  field.dataset.multilineOutput = '';
}

function initializeActionsControl(container) {
  const actions = [...container.children];
  if (!container.dataset.label || actions.length === 0 ||
      actions.some((action) => !(action instanceof HTMLButtonElement))) {
    throw new Error('Invalid in-step actions control configuration');
  }
  const content = document.getElementById('actions-control-template').content.cloneNode(true);
  content.querySelector('h2').dataset.i18n = container.dataset.label;
  content.querySelector('.in-step-actions').append(...actions);
  container.append(content);
}

function initializeControls(inputActions, selectActions, copyAction, resetAction, resetHandlers) {
  const templates = {
    input: document.getElementById('input-control-template'),
    output: document.getElementById('output-control-template'),
    preview: document.getElementById('preview-control-template'),
  };

  document.querySelectorAll('[data-control]').forEach((container) => {
    const { control, fieldId, label, labelText, rows, lengthKind, meta, metaText } = container.dataset;
    if (control === 'actions') {
      initializeActionsControl(container);
      return;
    }
    const template = templates[control];
    if (!template || !fieldId || (!label && !labelText) || !/^[1-9]\d*$/.test(rows || '') ||
        !['base64', 'secret'].includes(lengthKind) || (!meta && !metaText && lengthKind !== 'secret')) {
      throw new Error(`Invalid control configuration: ${fieldId || control}`);
    }

    const content = template.content.cloneNode(true);
    const field = content.querySelector('textarea');
    const fieldLabel = content.querySelector('label');
    field.id = fieldId;
    field.rows = Number(rows);
    field.dataset.lengthKind = lengthKind;
    fieldLabel.htmlFor = fieldId;
    const labelTarget = fieldLabel.querySelector('strong, [data-control-label]') ||
      fieldLabel.querySelector('.field-label-text');
    if (label) labelTarget.dataset.i18n = label;
    else labelTarget.textContent = labelText;
    const description = content.querySelector('.field-description');
    if (description) {
      if (lengthKind === 'secret') description.dataset.secretDescriptionFor = fieldId;
      else if (meta) description.dataset.i18n = meta;
      else description.textContent = metaText;
    }
    const counter = content.querySelector('.output-count');
    if (counter) {
      counter.dataset.characterCountFor = fieldId;
      counter.dataset.i18nTitle = lengthKind === 'secret' ? 'encodingCapacityDescription' : 'decodedLengthDescription';
    }
    if (control === 'input') {
      const { error, inputAction } = container.dataset;
      if (!error || !Object.hasOwn(inputActions, inputAction)) {
        throw new Error(`Invalid input control configuration: ${fieldId}`);
      }
      field.setAttribute('aria-errormessage', error);
      field.addEventListener('input', inputActions[inputAction]);
    } else {
      field.readOnly = true;
      if (control === 'preview') {
        field.addEventListener('copy', (event) => event.preventDefault());
        const collapseSelection = () => {
          if (field.selectionStart !== field.selectionEnd) field.setSelectionRange(field.selectionEnd, field.selectionEnd);
        };
        field.addEventListener('select', collapseSelection);
        document.addEventListener('selectionchange', collapseSelection);
      } else {
        const { copy, copyId, copyLabel, copyTarget } = container.dataset;
        if (!['always', 'fixed', 'conditional'].includes(copy)) {
          throw new Error(`Invalid copy configuration: ${fieldId}`);
        }
        const button = content.querySelector('button');
        button.querySelector('span').dataset.i18n = copyLabel || 'copy';
        if (copyId) button.id = copyId;
        if (copy === 'fixed') button.dataset.copyWhenFixed = '';
        if (copy !== 'always') button.disabled = true;
        const lockButton = container.querySelector(':scope > [data-output-lock]');
        const shareButton = container.querySelector(':scope > [data-output-share]');
        if (copyTarget) {
          const target = document.getElementById(copyTarget);
          if (!target?.closest('.step-actions') || lockButton || shareButton ||
              target.closest('.step-item') !== container.closest('.step-item')) {
            throw new Error(`Invalid output copy target: ${fieldId}`);
          }
          if (Object.hasOwn(container.dataset, 'inlineCopy')) {
            const inlineButton = button.cloneNode(true);
            inlineButton.removeAttribute('id');
            inlineButton.dataset.inlineCopyFor = copyId;
            inlineButton.addEventListener('click', () => copyAction(fieldId, inlineButton));
            button.before(inlineButton);
          }
          target.replaceWith(button);
        } else if (lockButton || shareButton) {
          if (lockButton && (!(lockButton instanceof HTMLButtonElement) || copy !== 'conditional')) {
            throw new Error(`Invalid output lock configuration: ${fieldId}`);
          }
          if (shareButton && !(shareButton instanceof HTMLButtonElement)) {
            throw new Error(`Invalid output share configuration: ${fieldId}`);
          }
          const actions = document.createElement('div');
          actions.className = 'btn-row';
          button.replaceWith(actions);
          if (lockButton) actions.append(lockButton);
          actions.append(button);
          if (shareButton) actions.append(shareButton);
        }
        button.addEventListener('click', () => copyAction(fieldId, button));
        if (Object.hasOwn(container.dataset, 'secret')) field.classList.add('final-secret-output');
      }
    }
    container.append(content);
    if (control !== 'input') outputResizeObserver.observe(field);
  });

  const resetTemplate = document.getElementById('reset-control-template');
  document.querySelectorAll('[data-reset-control]').forEach((placeholder) => {
    const { resetControl, from, resetHandler } = placeholder.dataset;
    if (resetControl !== 'step' || !/^[1-5]$/.test(from) ||
        (resetHandler && !Object.hasOwn(resetHandlers, resetHandler))) {
      throw new Error('Invalid reset control configuration');
    }
    const button = resetTemplate.content.firstElementChild.cloneNode(true);
    const key = 'resetStep';
    button.dataset.i18n = key;
    button.dataset.i18nTitle = `${key}Description`;
    button.dataset.i18nAriaLabel = `${key}Accessible`;
    button.dataset.resetStep = '';
    button.addEventListener('click', () => {
      if (resetHandler) resetHandlers[resetHandler]();
      else resetAction(Number(from));
    });
    placeholder.replaceWith(button);
  });

  const selectTemplate = document.getElementById('select-control-template');
  document.querySelectorAll('[data-select-control]').forEach((placeholder) => {
    const { selectControl, fieldId, ariaLabel, changeAction } = placeholder.dataset;
    const options = document.getElementById(selectControl);
    if (!(options instanceof HTMLTemplateElement) || !fieldId || !Object.hasOwn(selectActions, changeAction)) {
      throw new Error(`Invalid select control configuration: ${fieldId || selectControl}`);
    }
    const select = selectTemplate.content.firstElementChild.cloneNode(true);
    select.id = fieldId;
    if (ariaLabel) select.dataset.i18nAriaLabel = ariaLabel;
    select.append(options.content.cloneNode(true));
    select.addEventListener('change', (event) => selectActions[changeAction](event.target.value));
    placeholder.replaceWith(select);
  });
}
