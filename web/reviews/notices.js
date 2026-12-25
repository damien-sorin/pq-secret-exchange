const reviewLabels = {
  de: {
    title: 'Box-Review',
    language: 'Sprache',
    description: 'Alle Meldungen der drei Anwendungsschritte, jeweils eine Box pro Textvariante. Hier werden auch Meldungen gleichzeitig angezeigt, die sich im echten Ablauf ausschließen.',
    samples: 'Nur Testdaten, keine echten Schlüssel oder Geheimnisse. Der Tooltip der Kopfzeile nennt den Übersetzungsschlüssel.',
    expand: 'Alle Boxen ausklappen',
    collapse: 'Alle Boxen einklappen',
    tests: 'Anwendung testen',
    count: 'Meldungen',
  },
  en: {
    title: 'Notice review',
    language: 'Language',
    description: 'All messages from the three application steps, with one box per text variant. Messages that are mutually exclusive in the real workflow are shown together here.',
    samples: 'Test data only, no real keys or secrets. The heading tooltip identifies the translation key.',
    expand: 'Expand all notices',
    collapse: 'Collapse all notices',
    tests: 'Test application',
    count: 'messages',
  },
};

function setReviewLanguage(selected) {
  if (!Object.hasOwn(reviewLabels, selected) || !Object.hasOwn(translations, selected)) {
    throw new Error(`Unsupported review language: ${selected}`);
  }
  language = selected;
  document.documentElement.lang = selected;
  document.title = reviewLabels[selected].title;
  document.querySelectorAll('[data-review-i18n]').forEach((el) => {
    el.textContent = reviewLabels[selected][el.dataset.reviewI18n];
  });
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll('[data-notice]').forEach((message) => {
    if (message.dataset.noticeKey === 'sasNotice') return;
    message.innerHTML = t(message.dataset.noticeKey,
      getNoticeDefinition(message.dataset.noticeKey).sampleParams);
  });
  document.querySelectorAll('.step-item').forEach((step) => {
    step.querySelector('.step-actions .sub').textContent =
      `${step.querySelectorAll('[data-notice]').length} ${reviewLabels[selected].count}`;
  });
  refreshNotices();
}

function setAllNoticesOpen(open) {
  if (open) {
    document.querySelectorAll('.step-item').forEach((step) => {
      step.dataset.expanded = 'true';
      step.querySelector('.step-header').setAttribute('aria-expanded', 'true');
    });
  }
  document.querySelectorAll('.notice').forEach((box) => { box.open = open; });
}

function initializeNoticeReview() {
  document.getElementById('reviewSteps').replaceChildren();
  NOTICE_STEPS.forEach((definition, index) => {
    const step = document.getElementById('review-step-template').content.firstElementChild.cloneNode(true);
    step.id = `review-step-${index}`;
    step.dataset.noticeStep = definition.id;
    if (index === 0) step.classList.add('exchange-options');
    const heading = step.querySelector('.step-title');
    heading.id = `${step.id}-title`;
    heading.dataset.i18n = definition.title;
    step.setAttribute('aria-labelledby', heading.id);
    step.querySelector('.step-number').textContent = String(index + 1);
    const content = step.querySelector('.step-content');
    content.id = `${step.id}-content`;
    const toggle = step.querySelector('.step-header');
    toggle.setAttribute('aria-controls', content.id);
    toggle.addEventListener('click', () => {
      const expanded = step.dataset.expanded !== 'true';
      step.dataset.expanded = String(expanded);
      toggle.setAttribute('aria-expanded', String(expanded));
    });
    NOTICE_ORDER.forEach((kind) => {
      Object.entries(NOTICE_DEFINITIONS)
        .filter(([, notice]) => notice.kind === kind && notice.steps.includes(definition.id))
        .forEach(([key]) => {
          const message = document.createElement('div');
          message.id = `${step.id}-${key}`;
          message.dataset.notice = kind;
          message.dataset.noticeKey = key;
          if (key === 'sasNotice') {
            message.innerHTML = '<div class="sas-hint"><span class="sas-label"><span class="tooltip"><button type="button" class="tooltip-trigger" aria-describedby="review-sas-tooltip">SAS</button><span class="tooltip-content" id="review-sas-tooltip" role="tooltip" data-i18n="sasDescription"></span></span> <span data-i18n="sasTitle"></span></span><strong class="sas">abcd-efgh</strong></div><p data-i18n="sasNotice"></p>';
          }
          step.querySelector('.notice-stack').append(message);
        });
    });
    document.getElementById('reviewSteps').append(step);
  });

  initializeNotices();
  document.querySelectorAll('[data-notice]').forEach((message) => {
    message.closest('.notice').querySelector('summary').title = message.dataset.noticeKey;
  });
  setReviewLanguage(document.getElementById('reviewLanguage').value);
  setAllNoticesOpen(false);
}

initializeNoticeReview();
document.getElementById('reviewLanguage').addEventListener('change', (event) => {
  setReviewLanguage(event.target.value);
});
document.getElementById('expandNotices').addEventListener('click', () => setAllNoticesOpen(true));
document.getElementById('collapseNotices').addEventListener('click', () => setAllNoticesOpen(false));
