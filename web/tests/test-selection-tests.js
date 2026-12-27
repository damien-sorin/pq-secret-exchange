const result = document.getElementById('result');

async function checkTestPage(path, expectedStatus, check) {
  const frame = document.createElement('iframe');
  frame.style.cssText = 'position: absolute; left: -10000px; width: 1000px; height: 800px';
  document.body.append(frame);
  try {
    const loaded = new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`Timed out loading ${path}`)), 10000);
      frame.addEventListener('load', () => { clearTimeout(timeout); resolve(); }, { once: true });
      frame.addEventListener('error', () => {
        clearTimeout(timeout);
        reject(new Error(`Unable to load ${path}`));
      }, { once: true });
    });
    frame.src = path;
    await loaded;
    const deadline = performance.now() + 30000;
    const output = frame.contentDocument.getElementById('result');
    while (!output.dataset.status && performance.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    if (output.dataset.status !== expectedStatus) {
      throw new Error(`${path}: expected ${expectedStatus}, got ${output.textContent}`);
    }
    check(frame.contentDocument, output);
  } finally {
    frame.remove();
  }
}

(async () => {
  try {
    await checkTestPage('crypto-configuration.html?category=defaults&category=hkdf', 'passed', (doc, output) => {
      if (output.textContent !== 'Passed: defaults, hkdf.' ||
          !doc.querySelector('#testCategories a[href*="category=matrix"]')) {
        throw new Error('Multiple selected categories or navigation were incorrect');
      }
    });
    await checkTestPage('crypto-configuration.html?category=defaults,unknown', 'failed', (_doc, output) => {
      if (!output.textContent.includes('Unknown test category: unknown')) {
        throw new Error('An unknown category was not reported');
      }
    });
    await checkTestPage('crypto-configuration.html?category=', 'failed', (_doc, output) => {
      if (!output.textContent.includes('Unknown test category:')) throw new Error('An empty category was accepted');
    });
    await checkTestPage('notices-tests.html?category=configuration', 'passed', (doc) => {
      const rows = [...doc.querySelectorAll('#cases [data-notice-step]')];
      if (!rows.length || rows.some((row) => row.dataset.noticeStep !== 'step-0')) {
        throw new Error('Notice category included a different step or no scenarios');
      }
    });
    result.dataset.status = 'passed';
    result.textContent = 'Test category selection tests passed.';
  } catch (error) {
    result.dataset.status = 'failed';
    result.textContent = `Test category selection tests failed: ${error.message}`;
    console.error(error);
  }
})();
