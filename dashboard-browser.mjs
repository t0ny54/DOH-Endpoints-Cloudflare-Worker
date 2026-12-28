// Optional end-to-end check of the dashboard in a real browser. It runs the Worker's own fetch()
// handler behind a local HTTP server, then drives the page with Playwright and fails on any page
// error or Content-Security-Policy violation. Playwright is not a project dependency:
//   npm install --no-save playwright && npx playwright install chromium
//   npm run test:dashboard
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';

let chromium;
try {
  ({ chromium } = await import('playwright'));
} catch (_) {
  console.error('Playwright is not installed. See the instructions at the top of dashboard-browser.mjs.');
  process.exit(1);
}
const { default: worker } = await import('./Worker.js');

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const origin = `http://127.0.0.1:${server.address().port}`;
    const response = await worker.fetch(new Request(origin + req.url, {
      method: req.method,
      headers: req.headers,
      body: chunks.length ? Buffer.concat(chunks) : undefined
    }));
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch (err) {
    // A thrown handler must fail this one request, not leave the browser waiting on it.
    res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
    res.end(`handler error: ${err?.message || err}`);
  }
});
const problems = [];
let browser = null;
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  // The storage key is read from the served script, so this test cannot drift from the page's own copy.
  const preflight = await fetch(`${base}/`, { signal: AbortSignal.timeout(5_000) });
  assert.equal(preflight.status, 200, 'the dashboard preflight must return HTTP 200');
  const LANG_KEY = (await preflight.text()).match(/const LANG_KEY = '([^']+)';/)?.[1];
  assert.ok(LANG_KEY, 'the served script must declare LANG_KEY');

  try {
    browser = await chromium.launch();
  } catch (err) {
    throw new Error('Chromium could not start. Install it with: npx playwright install chromium (or set PLAYWRIGHT_BROWSERS_PATH to a directory whose browser matches this Playwright version).', { cause: err });
  }
  const page = await browser.newPage();
  page.on('pageerror', (err) => problems.push(`pageerror: ${err.message}`));
  // Chromium reports CSP violations as console errors.
  page.on('console', (msg) => { if (msg.type() === 'error') problems.push(`console: ${msg.text()}`); });
  await page.goto(`${base}/`, { waitUntil: 'load' });
  // Loading the page must not persist a language the visitor never chose.
  assert.equal(await page.evaluate((k) => localStorage.getItem(k), LANG_KEY), null);

  // Language menu: open, pick each language, and check the title and lang attribute.
  for (const lang of ['fa', 'zh', 'en']) {
    if (!(await page.isVisible('#langMenu'))) await page.click('#langToggle');
    await page.click(`.lang-option[data-lang="${lang}"]`);
    assert.equal(await page.getAttribute('html', 'lang'), lang);
    assert.equal(await page.getAttribute('html', 'dir'), lang === 'fa' ? 'rtl' : 'ltr', `${lang} must set the document direction`);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).direction), lang === 'fa' ? 'rtl' : 'ltr', `${lang} body must inherit the direction`);
    const expectedTabListLabel = {
      fa: 'گزینه‌های راه‌اندازی مرورگر',
      zh: '浏览器设置选项',
      en: 'Browser setup options'
    }[lang];
    assert.equal(await page.getAttribute('#tabList', 'aria-label'), expectedTabListLabel, `${lang} tab list must have a localized accessible name`);
  }
  assert.equal(await page.innerText('#mainTitle'), 'Secure DNS over HTTPS');
  assert.equal(await page.title(), 'Secure DNS over HTTPS (DoH) Pro');

  // Keyboard: choosing a language or pressing Escape must leave focus on the language toggle, not on <body>.
  await page.focus('#langToggle');
  await page.keyboard.press('Enter');
  await page.focus('.lang-option[data-lang="en"]');
  await page.keyboard.press('Enter');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'langToggle', 'choosing a language keeps focus on the toggle');
  await page.keyboard.press('Enter');
  await page.focus('.lang-option[data-lang="zh"]');
  await page.keyboard.press('Escape');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'langToggle', 'Escape keeps focus on the toggle');
  assert.equal(await page.getAttribute('#langMenu', 'hidden'), '', 'Escape closes the language menu');
  await page.keyboard.press('Enter');
  await page.focus('.lang-option[data-lang="en"]');
  await page.keyboard.press('Enter');

  // Tabs: only the selected panel is visible.
  await page.click('#btnF');
  assert.equal(await page.getAttribute('#firefox', 'hidden'), null);
  assert.notEqual(await page.getAttribute('#chrome', 'hidden'), null);
  await page.click('#btnC');

  // Keyboard (WAI-ARIA tabs pattern): arrows wrap, Home and End jump to the ends, and focus follows selection.
  await page.focus('#btnC');
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'btnF');
  assert.equal(await page.getAttribute('#firefox', 'hidden'), null);
  assert.equal(await page.getAttribute('#btnF', 'tabindex'), '0');
  assert.equal(await page.getAttribute('#btnC', 'tabindex'), '-1');
  await page.keyboard.press('End');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'btnM');
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'btnC', 'ArrowRight wraps to the first tab');
  await page.keyboard.press('ArrowLeft');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'btnM', 'ArrowLeft wraps to the last tab');
  await page.keyboard.press('Home');
  assert.equal(await page.getAttribute('#btnC', 'aria-selected'), 'true');
  assert.equal(await page.getAttribute('#chrome', 'hidden'), null);
  // With no focusable descendants, Tab from the selected tab must move to its tab panel.
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'chrome', 'Tab from the active tab moves focus into the text-only panel');
  assert.equal(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), 'solid', 'the focused panel has a visible keyboard focus indicator');
  await page.focus('#btnC');
  // The language toggle is a disclosure button, so it does not announce a menu.
  assert.equal(await page.getAttribute('#langToggle', 'aria-haspopup'), null);

  // Copy feedback appears on the button (the clipboard write is asynchronous, so poll).
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base });
  await page.click('#copyBtn');
  for (let i = 0; i < 50 && (await page.innerText('#txtCopy')) === 'COPY ENDPOINT'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.equal(await page.innerText('#txtCopy'), 'LINK CAPTURED!');
  // The same confirmation must reach the live region that screen readers announce.
  assert.equal(await page.textContent('#copyStatus'), 'LINK CAPTURED!', 'copy confirmation must reach the live region');

  // A stored language is applied on load.
  await page.evaluate(([k, v]) => localStorage.setItem(k, v), [LANG_KEY, 'zh']);
  await page.reload({ waitUntil: 'load' });
  assert.equal(await page.innerText('#mainTitle'), 'Secure DoH 安全加密中心');
  assert.equal(await page.title(), 'Secure DoH 安全加密中心');
  // The copy feedback follows the active language, not only English.
  await page.click('#copyBtn');
  for (let i = 0; i < 50 && (await page.innerText('#txtCopy')) !== '已复制!'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.equal(await page.innerText('#txtCopy'), '已复制!');
  assert.equal(await page.textContent('#copyStatus'), '已复制!', 'copy confirmation must reach the live region in Chinese');
  await page.click('#langToggle');
  await page.click('.lang-option[data-lang="en"]');
  assert.equal(await page.innerText('#txtCopy'), 'COPY ENDPOINT', 'switching language resets the button');
  assert.equal(await page.textContent('#copyStatus'), '', 'switching language must clear the live region too');

  // A stored value that names an inherited property must fall back to English, not render "undefined".
  for (const stored of ['constructor', 'toString', '__proto__']) {
    await page.evaluate(([k, value]) => localStorage.setItem(k, value), [LANG_KEY, stored]);
    await page.reload({ waitUntil: 'load' });
    assert.equal(await page.innerText('#mainTitle'), 'Secure DNS over HTTPS', stored);
    assert.equal(await page.getAttribute('html', 'lang'), 'en', stored);
    assert.equal(await page.innerText('#currentLang'), 'ENGLISH', stored);
  }
  assert.deepEqual(problems, [], `page errors or CSP violations:\n${problems.join('\n')}`);
} finally {
  try {
    await browser?.close();
  } finally {
    if (server.listening) {
      await new Promise((resolve) => {
        server.close(() => resolve());
        // Close keep-alive and any remaining in-flight HTTP sockets during failure cleanup.
        server.closeAllConnections?.();
      });
    }
  }
}
console.log('DASHBOARD BROWSER TEST: PASS');
