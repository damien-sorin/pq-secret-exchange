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
    const { control, fieldId, label, labelText, rows } = container.dataset;
    if (control === 'actions') {
      initializeActionsControl(container);
      return;
    }
    const template = templates[control];
    if (!template || !fieldId || (!label && !labelText) || !/^[1-9]\d*$/.test(rows || '')) {
      throw new Error(`Invalid control configuration: ${fieldId || control}`);
    }

    const content = template.content.cloneNode(true);
    const field = content.querySelector('textarea');
    const fieldLabel = content.querySelector('label');
    field.id = fieldId;
    field.rows = Number(rows);
    fieldLabel.htmlFor = fieldId;
    const labelTarget = fieldLabel.querySelector('strong') || fieldLabel;
    if (label) labelTarget.dataset.i18n = label;
    else labelTarget.textContent = labelText;

    if (control === 'input') {
      const { error, inputAction } = container.dataset;
      if (!error || !Object.hasOwn(inputActions, inputAction)) {
        throw new Error(`Invalid input control configuration: ${fieldId}`);
      }
      field.setAttribute('aria-errormessage', error);
      field.addEventListener('input', inputActions[inputAction]);
    } else {
      field.readOnly = true;
      content.querySelector('.output-count').dataset.characterCountFor = fieldId;
      if (control === 'preview') {
        field.addEventListener('copy', (event) => event.preventDefault());
      } else {
        const { meta, metaText, statusId, copy, copyId, copyLabel } = container.dataset;
        const metaElement = content.querySelector('.label-row > .sub');
        if (meta) metaElement.dataset.i18n = meta;
        else if (metaText) metaElement.textContent = metaText;
        else if (statusId) metaElement.id = statusId;
        else metaElement.remove();
        if (!['always', 'fixed', 'conditional'].includes(copy)) {
          throw new Error(`Invalid copy configuration: ${fieldId}`);
        }
        const button = content.querySelector('button');
        button.querySelector('span').dataset.i18n = copyLabel || 'copy';
        if (copyId) button.id = copyId;
        if (copy === 'fixed') button.dataset.copyWhenFixed = '';
        if (copy !== 'always') button.disabled = true;
        const lockButton = container.querySelector(':scope > [data-output-lock]');
        if (lockButton) {
          if (!(lockButton instanceof HTMLButtonElement) || copy !== 'conditional') {
            throw new Error(`Invalid output lock configuration: ${fieldId}`);
          }
          const actions = document.createElement('div');
          actions.className = 'btn-row';
          button.replaceWith(actions);
          actions.append(lockButton, button);
        }
        button.addEventListener('click', () => copyAction(fieldId, button));
        if (Object.hasOwn(container.dataset, 'secret')) field.classList.add('final-secret-output');
      }
    }
    container.append(content);
  });

  const resetTemplate = document.getElementById('reset-control-template');
  document.querySelectorAll('[data-reset-control]').forEach((placeholder) => {
    const { resetControl, from, resetHandler } = placeholder.dataset;
    if (!['step', 'all'].includes(resetControl) || !/^[1-5]$/.test(from) ||
        (resetHandler && !Object.hasOwn(resetHandlers, resetHandler))) {
      throw new Error('Invalid reset control configuration');
    }
    const button = resetTemplate.content.firstElementChild.cloneNode(true);
    const key = resetControl === 'step' ? 'resetStep' : 'resetAll';
    button.dataset.i18n = key;
    button.dataset.i18nTitle = `${key}Description`;
    button.dataset.i18nAriaLabel = `${key}Accessible`;
    if (resetControl === 'step') button.dataset.resetStep = '';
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
