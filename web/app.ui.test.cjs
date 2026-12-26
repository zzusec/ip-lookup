// Browser regression tests use synthetic API responses; no third-party traffic leaves this suite.
// Run: node --test web/app.ui.test.cjs
// Optional screenshots: IP_LOOKUP_SCREENSHOTS=/absolute/path node --test web/app.ui.test.cjs
'use strict';

const {test, before, after} = require('node:test');
const assert = require('node:assert/strict');
const {createServer} = require('node:http');
const {readFile, mkdir} = require('node:fs/promises');
const {existsSync} = require('node:fs');
const {join} = require('node:path');

const playwright = ['playwright', '/opt/homebrew/lib/node_modules/@playwright/cli/node_modules/playwright']
  .map(name => { try { return require.resolve(name); } catch { return null; } }).find(Boolean);
if (!playwright) throw new Error('Install Playwright to run browser tests; this suite downloads no dependencies.');
const {chromium} = require(playwright);

const SELF = '1.1.1.1', TARGET = '8.8.8.8';
const V6 = '2606:4700:4700:1111:2222:3333:4444:5555';
let browser, server, origin;

before(async () => {
  const assets = new Map([
    ['/static/client.js', ['static/client.js', 'application/javascript']],
    ['/static/app.js', ['static/app.js', 'application/javascript']],
    ['/static/connection.js', ['static/connection.js', 'application/javascript']],
    ['/static/style.css', ['static/style.css', 'text/css']],
    ['/static/favicon.svg', ['static/favicon.svg', 'image/svg+xml']],
    ['/static/vendor/leaflet/leaflet.js', ['static/vendor/leaflet/leaflet.js', 'application/javascript']],
    ['/static/vendor/leaflet/leaflet.css', ['static/vendor/leaflet/leaflet.css', 'text/css']],
  ]);
  server = createServer(async (req, res) => {
    const path = new URL(req.url, 'http://localhost').pathname;
    const asset = assets.get(path);
    try {
      if (asset) {
        res.writeHead(200, {'Content-Type': asset[1]});
        return res.end(await readFile(join(__dirname, asset[0])));
      }
      if (path.startsWith('/api/') || path.startsWith('/static/')) return res.writeHead(404).end();
      const ip = decodeURIComponent(path.slice(1)) || SELF;
      const html = (await readFile(join(__dirname, 'index.html'), 'utf8')).replaceAll('__IP_ADDRESS__', ip);
      res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'});
      res.end(html);
    } catch {
      res.writeHead(500).end();
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  const cached = join(process.env.HOME, 'Library/Caches/ms-playwright/chromium_headless_shell-1228/chrome-headless-shell-mac-arm64/chrome-headless-shell');
  browser = await chromium.launch({headless: true,
    ...(process.env.CHROMIUM_PATH ? {executablePath: process.env.CHROMIUM_PATH}
      : existsSync(cached) ? {executablePath: cached} : {})});
});

after(async () => {
  await browser?.close();
  if (server) await new Promise(resolve => server.close(resolve));
});

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return {promise, resolve};
}

function report(ip, value = ip === TARGET ? 42 : 85) {
  return {
    ip, version: ip.includes(':') ? 6 : 4, mode: 'full', queried_at: '2026-11-05T07:00:00Z', elapsed_ms: 12,
    verdict: {type: 'cdn', type_label: 'CDN', label: 'CDN', confidence: 'high',
      evidence: [{kind: 'cdn', source: 'Fixture Evidence Source', detail: 'Fixture Evidence Detail', weight: 15}]},
    score: {value, level: value >= 90 ? '极度纯净' : value >= 78 ? '纯净' : value >= 55 ? '一般' : value >= 30 ? '风险偏高' : '可疑',
      factors: [{name: 'Fixture Score Deduction', delta: -15}]},
    flags: {is_cdn: true},
    native: {status: 'native', label: '原生 IP', registered_country: 'AU', geo_country: 'AU', registry: 'Fixture Registry'},
    geo: {country: 'Fixture Country', country_code: 'AU', region: 'Fixture Region', city: 'Fixture City', lat: 0, lon: 0},
    network: {asn: 13335, as_name: 'Fixture Network Name', as_domain: 'example.org', as_country: 'AU',
      net_range: '1.1.1.0 – 1.1.1.255', prefix: '1.1.1.0/24', isp: 'Fixture ISP', org: 'Fixture Organization'},
    geo_sources: [
      {source: 'Merged-IP', country: 'Fixture Country', country_code: 'AU', region: 'Fixture Region', city: 'Fixture City'},
      {source: 'Fixture Hidden Geolocation Source', country: 'Fixture Hidden Geolocation Country'},
    ],
    risk: [{source: 'Fixture Provider Source', value: 0, detail: 'Fixture Risk Detail'}],
    dnsbl: [
      {zone: 'clean.fixture.test', listed: false},
      {zone: 'error.fixture.test', listed: false, error: 'Fixture DNSBL Timeout'},
    ],
    sources: [
      {name: 'Fixture Provider Source', kind: 'online', status: 'ok', ms: 8, reputation_source: true, reputation: true},
      {name: 'Fixture Failed Source', kind: 'online', status: 'timeout', ms: 12,
        error: 'Fixture Source Timeout', reputation_source: true},
      {name: 'DNSBL', kind: 'dns', status: 'ok', ms: 3},
    ],
  };
}

function locatedReport(ip, value) {
  const result = report(ip, value);
  result.score.data_status = 'limited';
  result.score.coverage = {received: 3, total: 6};
  return {...result, geo: {...result.geo, lat: -33.86, lon: 151.2, accuracy_km: 10}};
}

async function fixture({width = 1440, height = width === 393 ? 852 : 900, colorScheme = 'light', javascriptEnabled = true,
  siteOrigin = origin, lookup = ip => ({json: report(ip)}), clipboardOK = true} = {}) {
  const context = await browser.newContext({viewport: {width, height},
    colorScheme, javaScriptEnabled: javascriptEnabled, timezoneId: 'Asia/Shanghai'});
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const requests = [], external = [], errors = [];
  let closed = false;
  page.on('pageerror', error => errors.push(error.message));
  await page.addInitScript(({clipboardOK}) => {
    window.__uiFetches = [];
    window.__uiProbeCalls = 0;
    const nativeFetch = window.fetch.bind(window);
    window.fetch = (input, options) => {
      const entry = {url: new URL(typeof input === 'string' ? input : input.url, location.href).href, aborted: false};
      window.__uiFetches.push(entry);
      options?.signal?.addEventListener('abort', () => { entry.aborted = true; }, {once: true});
      return nativeFetch(input, options).catch(error => {
        if (error.name === 'AbortError') entry.aborted = true;
        throw error;
      });
    };
    window.RTCPeerConnection = class {
      constructor() { window.__uiProbeCalls++; throw new Error('The IP report must not start WebRTC probes.'); }
    };
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
      writeText: async text => {
        if (!clipboardOK) throw new Error('Synthetic clipboard denial');
        window.__uiCopied = text;
      },
    }});
    if (!clipboardOK) document.execCommand = () => false;
  }, {clipboardOK});
  await page.route('**/*', async route => {
    const url = new URL(route.request().url());
    const done = deferred(), request = {url, method: route.request().method(), headers: route.request().headers(), done: done.promise};
    requests.push(request);
    try {
      if (url.origin !== siteOrigin) {
        external.push(url.origin + url.pathname);
        if (url.protocol === 'https:' && url.hostname === 'tile.openstreetmap.org' && /^\/\d+\/\d+\/\d+\.png$/.test(url.pathname)) {
          return await route.fulfill({contentType: 'image/png', body: Buffer.from(
            'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6ZWQAAAAASUVORK5CYII=', 'base64')});
        }
        return await route.abort();
      }
      if (url.pathname === '/api/lookup' || url.pathname === '/api/ip') {
        const ip = url.searchParams.get('ip') || SELF;
        let response = url.pathname === '/api/lookup' ? await lookup(ip, request) : {json: {ip: SELF, version: 4}};
        if (response.json && url.pathname === '/api/lookup') {
          response = {...response, json: {...response.json, mode: url.searchParams.get('mode') || 'full'}};
        }
        return await route.fulfill(response);
      }
      if (siteOrigin !== origin) {
        const upstream = await fetch(origin + url.pathname + url.search);
        return await route.fulfill({
          status: upstream.status,
          headers: Object.fromEntries(upstream.headers.entries()),
          body: Buffer.from(await upstream.arrayBuffer()),
        });
      }
      await route.continue();
    } catch (error) {
      if (!closed && !/Target .*closed|Request is already handled|Invalid InterceptionId|intercepted request/i.test(error.message)) {
        errors.push(error.message);
      }
    } finally {
      done.resolve();
    }
  });
  return {page, requests, external, errors,
    lookups: () => requests.filter(request => request.url.pathname === '/api/lookup'),
    ipRequests: () => requests.filter(request => request.url.pathname === '/api/ip'),
    async close() { closed = true; await context.close(); },
  };
}

async function textIs(page, selector, value) {
  await page.waitForFunction(([selector, value]) => document.querySelector(selector)?.textContent.trim() === value,
    [selector, String(value)]);
}

async function settled(page, ip, score) {
  await textIs(page, '#ipAddress', ip);
  await textIs(page, '#scoreValue', score);
  await page.waitForFunction(() => document.querySelector('#result')?.getAttribute('aria-busy') === 'false');
}

async function submit(page, ip) {
  await page.locator('#qi').fill(ip);
  await page.locator('#q').evaluate(form => form.requestSubmit());
}

async function openScoreDetails(page) {
  const toggle = page.locator('#scoreDetailsToggle');
  assert.equal(await toggle.evaluate(button => button.tagName), 'BUTTON');
  assert.equal((await toggle.innerText()).trim(), '评分详情');
  assert.equal(await toggle.isEnabled(), true);
  await toggle.click();
  await page.locator('#scoreDetails').waitFor({state: 'visible'});
  assert.equal(await page.locator('#scoreDetails').evaluate(dialog => dialog instanceof HTMLDialogElement && dialog.open), true);
}

async function onlyExpectedTraffic(f, {map = false} = {}) {
  if (map) {
    assert.ok(f.external.every(url => /^https:\/\/tile\.openstreetmap\.org\/\d+\/\d+\/\d+\.png$/.test(url)),
      'only map tile requests may leave the site');
  } else {
    assert.deepEqual(f.external, [], 'a report without coordinates must make no external requests');
    assert.equal(f.requests.some(({url}) => /leaflet/.test(url.pathname)), false,
      'a report without coordinates must not load the map library');
  }
  assert.equal(f.requests.some(({url}) => /connection\.js/.test(url.pathname)), false,
    'the removed connection probes must not be loaded');
  assert.ok(f.lookups().some(({url}) => url.searchParams.get('mode') === 'fast'));
  assert.ok(f.lookups().some(({url}) => url.searchParams.get('mode') === 'full'));
  assert.equal(f.ipRequests().length, 0, 'fast lookup already provides the IP without a separate discovery request');
  assert.equal(await f.page.evaluate(() => window.__uiProbeCalls), 0);
  assert.deepEqual(f.errors, []);
}

async function screenshot(page, name, {fullPage = true} = {}) {
  if (!process.env.IP_LOOKUP_SCREENSHOTS) return;
  await mkdir(process.env.IP_LOOKUP_SCREENSHOTS, {recursive: true});
  await page.screenshot({path: join(process.env.IP_LOOKUP_SCREENSHOTS, name + '.png'), fullPage});
}

test('the server-rendered IP is readable before JavaScript runs', async () => {
  for (const path of ['/', '/' + TARGET]) {
    const f = await fixture({javascriptEnabled: false});
    try {
      await f.page.goto(origin + path);
      assert.equal((await f.page.locator('#ipAddress').innerText()).trim(), path === '/' ? SELF : TARGET);
      assert.equal((await f.page.locator('#scoreValue').innerText()).trim(), '—');
      assert.equal(f.lookups().length, 0);
      assert.deepEqual(f.external, []);
    } finally { await f.close(); }
  }
});

test('fast lookup shows the upper report while its purity rating waits for the full lookup', async () => {
  const gate = deferred();
  const f = await fixture({lookup: (ip, {url}) => url.searchParams.get('mode') === 'full'
    ? gate.promise : {json: report(ip, 100)}});
  try {
    await f.page.goto(origin);
    await f.page.waitForFunction(() => window.__uiFetches.some(({url}) => new URL(url).pathname === '/api/lookup'));
    await textIs(f.page, '#ipAddress', SELF);
    await f.page.getByText('Fixture Network Name', {exact: true}).first().waitFor();
    await textIs(f.page, '#scoreValue', '—');
    assert.match(await f.page.locator('#scoreLevel').innerText(), /^评估中/);
    assert.equal(await f.page.locator('#result').getAttribute('aria-busy'), 'true');
    assert.equal(await f.page.locator('#scoreDetailsToggle').isEnabled(), false,
      'an incomplete assessment must not open stale score details');
    assert.equal(await f.page.locator('#scoreDetails').isVisible(), false);
    assert.deepEqual(f.lookups().map(({url}) => url.searchParams.get('mode')).sort(), ['fast', 'full']);
    assert.equal(f.ipRequests().length, 0, 'an IP already rendered by the server needs no extra discovery request');
    await screenshot(f.page, 'loading');
    gate.resolve({json: report(SELF)});
    await settled(f.page, SELF, 85);
    await onlyExpectedTraffic(f);
  } finally { gate.resolve({json: report(SELF)}); await f.close(); }
});

test('the upper report shows IP type, geography and network while the removed lower sections stay absent', async () => {
  const f = await fixture();
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 85);
    await textIs(f.page, '#scoreLevel', '纯净');
    await textIs(f.page, '#scoreTotal', '/100');
    assert.equal(await f.page.locator('#copy').isVisible(), true);
    const summary = await f.page.locator('#result').innerText();
    assert.match(summary, /AS13335/);
    assert.match(summary, /example\.org/);
    assert.match(summary, /1\.1\.1\.0.*1\.1\.1\.255/);
    assert.match(summary, /Fixture (?:City|Region)/);
    assert.match(summary, /原生 IP/);
    assert.match(summary, /置信度/);
    assert.match(summary, /CDN/);
    assert.equal(await f.page.locator('#result .ring').isVisible(), true);
    assert.equal(await f.page.getByRole('heading', {name: '地理位置', exact: true}).isVisible(), true);
    assert.equal(await f.page.getByRole('heading', {name: /^网络(?:资料|信息)?$/}).isVisible(), true);
    const visibleText = await f.page.locator('body').innerText();
    assert.match(visibleText, /Fixture Country/);
    assert.match(visibleText, /Fixture Network Name/);
    assert.match(visibleText, /Fixture ISP/);
    assert.doesNotMatch(visibleText, /Fixture (?:Evidence|Score Deduction|Hidden Geolocation|Provider Source)/,
      'score deductions and source details appear only after opening score details');
    assert.doesNotMatch(await f.page.locator('#out').textContent(), /Fixture (?:Evidence|Score Deduction|Hidden Geolocation|Provider Source)/,
      'removed lower panels must not be hidden inside the main report');
    assert.equal(await f.page.locator('#out table, #connection, #out .map, #out .mapcard, #out .factors, #evidenceCard').count(), 0);
    assert.doesNotMatch(visibleText, /判定依据|多源地理|我的连接|连接明细|扣分|CC BY/);
    assert.equal(await f.page.locator('details').count(), 0, 'removed content must not be kept in collapsed panels');
    assert.equal(await f.page.locator('#attribution').count(), 0);
    assert.equal(await f.page.getByText('数据说明', {exact: true}).count(), 0,
      'the data attribution entry has been removed from the page');
    const riskTab = f.page.locator('#riskTab');
    assert.equal(await riskTab.isVisible(), true);
    await textIs(f.page, '#riskTab', 'IP风控值检测');
    assert.equal(await f.page.locator('footer a.gh-link').count(), 0);
    assert.equal(await f.page.locator('#scoreDetails').isVisible(), false);
    assert.equal(await f.page.locator('#scoreDetails').evaluate(dialog => dialog.closest('#out')), null,
      'the native dialog must survive result replacement outside #out');
    assert.equal(f.lookups().length, 2);
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('the IP风控值检测 tab points to the matching who.<domain> sibling for whichever ip.<domain> opened the page', async () => {
  for (const [siteOrigin, wantHref] of [
    ['https://ip.primary.example.com', 'https://who.primary.example.com/'],
    ['https://ip.backup.example.org', 'https://who.backup.example.org/'],
  ]) {
    const f = await fixture({siteOrigin});
    try {
      await f.page.goto(siteOrigin + '/');
      await settled(f.page, SELF, 85);
      const riskTab = f.page.locator('#riskTab');
      assert.equal(await riskTab.isVisible(), true);
      assert.equal(await riskTab.getAttribute('href'), wantHref);
      await onlyExpectedTraffic(f);
    } finally { await f.close(); }
  }
});

test('score details explain deductions, normalised risks, DNSBL results and source status in a dismissible dialog', async () => {
  const f = await fixture({lookup: ip => {
    const result = report(ip, 70);
    result.score.factors = [
      {name: 'Fixture Score Deduction', delta: -15},
      {name: 'DNSBL 命中 1 个', delta: -5},
      {name: '第三方风险分均值 40', delta: -10},
    ];
    result.score.data_status = 'limited';
    result.score.coverage = {received: 1, total: 2};
    Object.assign(result.risk[0], {value: 60, effective_value: 40, scoring_note: 'Fixture Risk Scoring Note'});
    result.dnsbl.unshift({zone: 'listed.fixture.test', listed: true, answer: '127.0.0.2'});
    result.sources[1].status = 'quota';
    result.sources[1].error = 'Fixture Source Error';
    result.sources[0].note = 'Fixture Source Note';
    return {json: result};
  }});
  try {
    await f.page.goto(origin + '/' + TARGET);
    await settled(f.page, TARGET, 70);
    assert.equal(await f.page.locator('#scoreDetails').isVisible(), false);
    assert.doesNotMatch(await f.page.locator('body').innerText(), /Fixture Score Deduction|listed\.fixture\.test/);
    await openScoreDetails(f.page);
    const details = await f.page.locator('#scoreDetailsBody').innerText();
    assert.ok(details.includes(TARGET), 'the detail view identifies the currently assessed IP');
    assert.match(details, /70/);
    assert.match(details, /Fixture Score Deduction/);
    assert.match(details, /-15|−15/);
    assert.match(details, /DNSBL 命中 1 个/);
    assert.match(details, /-5|−5/);
    assert.match(details, /第三方风险分均值 40/);
    assert.match(details, /-10|−10/);
    assert.match(details, /Fixture Provider Source/);
    assert.match(details, /Fixture Risk Detail/);
    assert.match(details, /60\s*\/\s*100/);
    assert.match(details, /40\s*\/\s*100/);
    assert.match(details, /Fixture Risk Scoring Note/);
    assert.match(details, /计分风险均值\s*40/);
    assert.match(details, /4.*取整.*扣\s*10\s*分/);
    assert.match(details, /标准化|归一化/);
    assert.match(details, /越高.{0,12}(?:风险|危险)|风险.{0,12}越高/);
    assert.match(details, /listed\.fixture\.test/);
    assert.match(details, /127\.0\.0\.2/);
    assert.match(details, /clean\.fixture\.test/);
    assert.match(details, /未命中/);
    assert.match(details, /error\.fixture\.test/);
    assert.match(details, /Fixture DNSBL Timeout/);
    assert.match(details, /Fixture Failed Source/);
    assert.match(details, /Fixture Source Error/);
    assert.match(details, /Fixture Source Note/);
    assert.match(details, /配额|额度|quota/);
    assert.match(details, /数据有限/);
    await screenshot(f.page, 'details', {fullPage: false});
    await f.page.keyboard.press('Escape');
    await f.page.locator('#scoreDetails').waitFor({state: 'hidden'});
    assert.equal(await f.page.evaluate(() => document.activeElement?.id), 'scoreDetailsToggle');
    await openScoreDetails(f.page);
    assert.equal(await f.page.locator('#scoreDetailsClose').evaluate(button => button.tagName), 'BUTTON');
    await f.page.locator('#scoreDetailsClose').click();
    await f.page.locator('#scoreDetails').waitFor({state: 'hidden'});
    assert.equal(await f.page.evaluate(() => document.activeElement?.id), 'scoreDetailsToggle');
    await settled(f.page, TARGET, 70);
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('score details treat provider names, risk details and errors as text', async () => {
  const source = '<img src=x onerror="window.__scoreInjected=true">';
  const riskDetail = '<script>window.__scoreInjected=true</script>';
  const sourceError = '<svg onload="window.__scoreInjected=true">Source error</svg>';
  const dnsError = '<img src=x onerror="window.__scoreInjected=true">DNS error';
  const f = await fixture({lookup: ip => {
    const result = report(ip, 70);
    result.score.factors.push({name: '第三方风险分均值 60', delta: -15});
    result.risk = [{source, value: 60, detail: riskDetail}];
    result.dnsbl = [{zone: 'unsafe.fixture.test', listed: false, error: dnsError}];
    result.sources = [{name: source, kind: 'online', status: 'error', error: sourceError}];
    return {json: result};
  }});
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 70);
    await openScoreDetails(f.page);
    const details = await f.page.locator('#scoreDetailsBody').innerText();
    for (const literal of [source, riskDetail, sourceError, dnsError]) assert.ok(details.includes(literal));
    assert.equal(await f.page.locator('#scoreDetailsBody img, #scoreDetailsBody svg, #scoreDetailsBody script, #scoreDetailsBody [onerror], #scoreDetailsBody [onload]').count(), 0);
    assert.equal(await f.page.evaluate(() => window.__scoreInjected), undefined);
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('failed checks are not rendered as negative blacklist or telemetry results', async () => {
  const f = await fixture({lookup: ip => ({json: {...report(ip), dnsbl: [{zone: 'timeout.test', listed: false, error: 'timeout'}],
    lists: [], flags: {}, score: {value: 100, data_status: 'unavailable'}, sources: [{name: 'DNSBL', status: 'error'}]}})});
  try {
    await f.page.goto(origin);
    await textIs(f.page, '#scoreLevel', '未能评估');
    const blacklist = await f.page.locator('#subnetCard').innerText();
    assert.doesNotMatch(blacklist, /未命中|0 命中|0 次|0 包|未见常见公开暴露端口/);
    assert.match(blacklist, /1 项未确认/);
    const security = await f.page.locator('#securityCard').innerText();
    assert.doesNotMatch(security, /纯净|未发现明显威胁|未检测到/);
  } finally { await f.close(); }
});

test('legacy score factors remain readable when optional risk and DNSBL fields are absent', async () => {
  const f = await fixture({lookup: ip => {
    const result = report(ip);
    delete result.risk;
    delete result.dnsbl;
    return {json: result};
  }});
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 85);
    await openScoreDetails(f.page);
    const details = await f.page.locator('#scoreDetailsBody').innerText();
    assert.match(details, /Fixture Score Deduction/);
    assert.match(details, /-15|−15/);
    assert.match(details, /风险/);
    assert.match(details, /DNSBL/);
    assert.match(details, /暂无|没有|未返回|未提供/);
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('network evidence distinguishes multiple origins, RPKI scope and unconfirmed PTRs', async () => {
  const f = await fixture({width: 393, lookup: ip => ({json: {...report(ip), network: {
    bgp_prefix: '192.0.2.0/24', bgp_origins: [64501, 64502], rpki: '有效', rpki_prefix: '192.0.2.0/24', rpki_asn: 64502,
    rdns: ['one.example', 'two.example'], fcrdns_checks: [{name: 'one.example', status: 'mismatch'}, {name: 'two.example', status: 'error'}],
  }}})});
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 85);
    const panel = await f.page.locator('#network').innerText();
    for (const label of ['多个起源', 'AS64501', 'AS64502 · 192.0.2.0/24', '回指其他 IP', '查询失败', 'FCrDNS 未确认']) assert.ok(panel.includes(label), label);
    assert.doesNotMatch(panel, /FCrDNS 未过|劫持/);
    assert.ok(await f.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const blacklist = await f.page.locator('#subnetCard').innerText();
    assert.match(blacklist, /0 \/ 1 命中[\s\S]*1 项未确认/);
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('a new lookup closes and clears score details before showing the next IP assessment', async () => {
  const next = deferred();
  const perIP = ip => {
    const result = report(ip, 85);
    result.score.factors = [{name: ip === SELF ? 'Previous IP deduction' : 'Current IP deduction', delta: -15}];
    return result;
  };
  const f = await fixture({lookup: (ip, {url}) => ip === TARGET && url.searchParams.get('mode') === 'full'
    ? next.promise : {json: perIP(ip)}});
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 85);
    await openScoreDetails(f.page);
    assert.match(await f.page.locator('#scoreDetailsBody').innerText(), /Previous IP deduction/);
    // A browser navigation or external query can start while a modal is open.
    await f.page.locator('#qi').evaluate((input, ip) => {
      input.value = ip;
      input.form.requestSubmit();
    }, TARGET);
    await f.page.locator('#scoreDetails').waitFor({state: 'hidden'});
    assert.equal((await f.page.locator('#scoreDetailsBody').textContent()).trim(), '',
      'the old detail snapshot must be removed as soon as the query changes');
    assert.equal(await f.page.locator('#scoreDetailsToggle').isEnabled(), false);
    next.resolve({json: perIP(TARGET)});
    await settled(f.page, TARGET, 85);
    await openScoreDetails(f.page);
    const details = await f.page.locator('#scoreDetailsBody').innerText();
    assert.ok(details.includes(TARGET));
    assert.match(details, /Current IP deduction/);
    assert.doesNotMatch(details, /Previous IP deduction|1\.1\.1\.1/);
    await onlyExpectedTraffic(f);
  } finally { next.resolve({json: perIP(TARGET)}); await f.close(); }
});

test('input validation, lookup, back/forward navigation and repeated self lookup preserve the selected IP', async () => {
  const f = await fixture();
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 85);
    const initialRequests = f.lookups().length;
    for (const invalid of ['not-an-ip', '192.0.2.1::', '1:2:3:4:5:192.0.2.1::']) {
      await submit(f.page, invalid);
      assert.equal(await f.page.locator('#qerr').isVisible(), true);
      assert.equal(await f.page.locator('#qi').getAttribute('aria-invalid'), 'true');
      assert.equal(new URL(f.page.url()).pathname, '/');
      assert.equal(f.lookups().length, initialRequests);
    }
    await settled(f.page, SELF, 85);
    await submit(f.page, TARGET);
    await settled(f.page, TARGET, 42);
    assert.equal(await f.page.locator('#qerr').isVisible(), false);
    assert.equal(new URL(f.page.url()).pathname, '/' + TARGET);
    await f.page.goBack();
    await settled(f.page, SELF, 85);
    await f.page.goForward();
    await settled(f.page, TARGET, 42);
    await f.page.locator('#me').click();
    await settled(f.page, SELF, 85);
    assert.equal(new URL(f.page.url()).pathname, '/');
    const previousCount = f.lookups().length;
    await f.page.locator('#me').click();
    await f.page.waitForFunction(expected => window.__uiFetches.filter(({url}) => new URL(url).pathname === '/api/lookup').length === expected,
      previousCount + 2);
    await settled(f.page, SELF, 85);
    assert.equal(f.lookups().length, previousCount + 2, '查我的 IP also rechecks an already selected self IP');
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('查我的 IP shows its fast report while the full purity assessment is pending', async () => {
  const full = deferred(), fast = deferred();
  const f = await fixture({lookup: (ip, {url}) => ip === SELF
    ? url.searchParams.get('mode') === 'fast' ? fast.promise : full.promise
    : {json: report(ip)}});
  try {
    await f.page.goto(origin + '/' + TARGET);
    await settled(f.page, TARGET, 42);
    await f.page.locator('#me').click();
    await f.page.waitForFunction(() => window.__uiFetches.filter(({url}) => {
      const parsed = new URL(url);
      return parsed.pathname === '/api/lookup' && !parsed.searchParams.has('ip');
    }).length === 2);
    await textIs(f.page, '#scoreValue', '—');
    fast.resolve({json: report(SELF, 100)});
    await textIs(f.page, '#ipAddress', SELF);
    await f.page.getByText('Fixture Network Name', {exact: true}).first().waitFor();
    await textIs(f.page, '#scoreValue', '—');
    assert.equal(await f.page.locator('#result').getAttribute('aria-busy'), 'true');
    assert.equal(f.lookups().length, 4);
    full.resolve({json: report(SELF, 93)});
    await settled(f.page, SELF, 93);
    await onlyExpectedTraffic(f);
  } finally {
    fast.resolve({json: report(SELF, 100)});
    full.resolve({json: report(SELF, 93)});
    await f.close();
  }
});

test('changing the query aborts the previous fetch and a late report cannot mix its IP or score into the result', async () => {
  const stale = deferred();
  const oldReport = {...report(SELF, 99), score: {value: 99, level: '极度纯净',
    factors: [{name: 'Stale score factor must stay absent', delta: -1}]}};
  const f = await fixture({lookup: ip => ip === SELF ? stale.promise : {json: report(ip, 42)}});
  try {
    await f.page.goto(origin);
    await f.page.waitForFunction(() => window.__uiFetches.some(({url}) => new URL(url).pathname === '/api/lookup'));
    await f.page.waitForFunction(() => window.__uiFetches.length === 2);
    const oldRequests = [...f.lookups()];
    await submit(f.page, TARGET);
    await settled(f.page, TARGET, 42);
    await f.page.waitForFunction(() => {
      const old = window.__uiFetches.filter(({url}) => {
        const parsed = new URL(url);
        return parsed.pathname === '/api/lookup' && !parsed.searchParams.has('ip');
      });
      return old.length === 2 && old.every(({aborted}) => aborted);
    });
    await openScoreDetails(f.page);
    stale.resolve({json: oldReport});
    await Promise.all(oldRequests.map(request => request.done));
    // Cross a rendering boundary after the old response handler has had a chance to settle.
    await f.page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await settled(f.page, TARGET, 42);
    assert.equal(new URL(f.page.url()).pathname, '/' + TARGET);
    assert.equal(await f.page.locator('#scoreDetails').isVisible(), true);
    const details = await f.page.locator('#scoreDetailsBody').innerText();
    assert.ok(details.includes(TARGET));
    assert.doesNotMatch(details, /Stale score factor must stay absent|1\.1\.1\.1/,
      'a late response must not overwrite the currently open detail snapshot');
    await onlyExpectedTraffic(f);
  } finally { stale.resolve({json: oldReport}); await f.close(); }
});

test('a late fast self report cannot replace a newer explicit query', async () => {
  const fast = deferred(), full = deferred();
  const f = await fixture({lookup: (ip, {url}) => ip === SELF
    ? url.searchParams.get('mode') === 'fast' ? fast.promise : full.promise
    : {json: report(ip)}});
  try {
    await f.page.goto(origin + '/' + TARGET);
    await settled(f.page, TARGET, 42);
    await f.page.locator('#me').click();
    await f.page.waitForFunction(() => window.__uiFetches.filter(({url}) => {
      const parsed = new URL(url);
      return parsed.pathname === '/api/lookup' && !parsed.searchParams.has('ip');
    }).length === 2);
    const oldRequests = f.lookups().filter(({url}) => !url.searchParams.has('ip'));
    await submit(f.page, '9.9.9.9');
    await settled(f.page, '9.9.9.9', 85);
    await f.page.waitForFunction(() => window.__uiFetches.filter(({url}) => {
      const parsed = new URL(url);
      return parsed.pathname === '/api/lookup' && !parsed.searchParams.has('ip');
    }).every(({aborted}) => aborted));
    fast.resolve({json: report(SELF, 100)});
    full.resolve({json: report(SELF, 99)});
    await Promise.all(oldRequests.map(request => request.done));
    await f.page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await settled(f.page, '9.9.9.9', 85);
    await onlyExpectedTraffic(f);
  } finally {
    fast.resolve({json: report(SELF, 100)});
    full.resolve({json: report(SELF, 99)});
    await f.close();
  }
});

for (const [name, status, json] of [
  ['full-report failure', 503, {error: 'Synthetic provider unavailable'}],
  ['rate limiting', 429, {error: '查询太频繁', retry_after: 7}],
]) {
  test(`${name} retains the IP and leaves purity unknown instead of showing 0 or 100`, async () => {
    const f = await fixture({lookup: (ip, {url}) => url.searchParams.get('mode') === 'fast'
      ? {json: report(ip, 100)} : {status, json}});
    try {
      await f.page.goto(origin + '/' + TARGET);
      await settled(f.page, TARGET, '—');
      await textIs(f.page, '#scoreLevel', '未能评估');
      const message = (await f.page.locator('#status').innerText()).trim();
      assert.ok(message.length > 0, 'the failure must be visible');
      if (status === 429) assert.match(message, /频繁|稍后|7/);
      assert.equal(await f.page.getByText('Fixture Network Name', {exact: true}).first().isVisible(), true,
        'a failed full report must preserve basic information returned by the fast lookup');
      assert.equal(f.lookups().length, 2, 'a failed full report must not trigger extra fallback requests');
      await onlyExpectedTraffic(f);
    } finally { await f.close(); }
  });
}

test('score data status distinguishes missing risk data from limited and sufficiently covered ratings', async () => {
  for (const [dataStatus, value, displayed, note] of [
    ['unavailable', 100, '—', '数据不足'],
    ['limited', 64, '64', '数据有限'],
    ['complete', 85, '85', '数据较充分'],
  ]) {
    const f = await fixture({lookup: ip => {
      const result = report(ip, value);
      result.score.data_status = dataStatus;
      result.score.coverage = {received: dataStatus === 'complete' ? 2 : dataStatus === 'limited' ? 1 : 0, total: 2};
      if (dataStatus === 'unavailable') {
        result.score.factors = [];
        result.risk = [];
        result.sources[0] = {...result.sources[0], status: 'empty', reputation: false};
      }
      return {json: result};
    }});
    try {
      await f.page.goto(origin + '/' + TARGET);
      await settled(f.page, TARGET, displayed);
      const score = f.page.locator('#score');
      assert.equal(await score.getByText(note, {exact: false}).isVisible(), true);
      assert.match(await score.locator('.score-data').innerText(), /[012]\/2 信誉源/);
      if (dataStatus === 'unavailable') {
        await textIs(f.page, '#scoreLevel', '未能评估');
        assert.doesNotMatch(await score.locator('.ring').getAttribute('aria-label'), /100|纯净/,
          'no successful risk data must not be presented as a perfect rating');
      }
      assert.equal(await f.page.getByText('Fixture Network Name', {exact: true}).first().isVisible(), true);
      await openScoreDetails(f.page);
      const details = await f.page.locator('#scoreDetailsBody').innerText();
      assert.ok(details.includes(TARGET));
      assert.ok(details.includes(note));
      if (dataStatus === 'unavailable') assert.match(details, /未能评估|没有|缺少|未返回|不足/,
        'an unknown rating still explains its missing reputation data');
      await onlyExpectedTraffic(f);
    } finally { await f.close(); }
  }
});

test('valid coordinates load the same-site map library and only OSM tiles, then disappear for an address without coordinates', async () => {
  const full = deferred();
  const f = await fixture({lookup: (ip, {url}) => ip !== SELF ? {json: report(ip)}
    : url.searchParams.get('mode') === 'full' ? full.promise : {json: locatedReport(ip, 100)}});
  try {
    await f.page.goto(origin);
    await f.page.locator('.map .leaflet-tile-loaded').first().waitFor();
    await textIs(f.page, '#scoreValue', '—');
    assert.equal(await f.page.getByRole('heading', {name: /^位置地图/}).isVisible(), true);
    assert.match(await f.page.locator('.map .leaflet-control-attribution').innerText(), /OpenStreetMap/);
    const tileCount = f.external.length;
    assert.ok(tileCount > 0, 'the map must request tiles instead of showing an empty placeholder');
    full.resolve({json: locatedReport(SELF, 85)});
    await settled(f.page, SELF, 85);
    await f.page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(f.external.length, tileCount, 'replacing fast with full data must keep an unchanged map');
    assert.equal(f.requests.filter(({url}) => url.pathname.endsWith('/leaflet.js')).length, 1);
    assert.equal(await f.page.locator('.map.leaflet-container').count(), 1);
    await submit(f.page, TARGET);
    await settled(f.page, TARGET, 42);
    assert.equal(await f.page.locator('.mapcard, .map').count(), 0);
    await onlyExpectedTraffic(f, {map: true});
  } finally { full.resolve({json: locatedReport(SELF, 85)}); await f.close(); }
});

test('reserved addresses have no numerical purity rating', async () => {
  const ip = '192.0.2.1';
  const f = await fixture({lookup: () => ({json: {...report(ip, 0), bogon: '文档示例地址（TEST-NET-1）'}})});
  try {
    await f.page.goto(origin + '/' + ip);
    await settled(f.page, ip, '—');
    assert.equal(await f.page.locator('#scoreTotal').isVisible(), false);
    assert.match(await f.page.locator('body').innerText(), /文档示例地址|保留地址/);
    assert.doesNotMatch(await f.page.locator('#scoreLevel').innerText(), /纯净|可疑/);
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('copying the displayed IP gives success or failure feedback', async () => {
  for (const clipboardOK of [true, false]) {
    const f = await fixture({clipboardOK});
    try {
      await f.page.goto(origin + '/' + TARGET);
      await settled(f.page, TARGET, 42);
      await f.page.locator('#copy').click();
      await textIs(f.page, '#copy', clipboardOK ? '已复制' : '复制失败');
      if (clipboardOK) assert.equal(await f.page.evaluate(() => window.__uiCopied), TARGET);
      await onlyExpectedTraffic(f);
    } finally { await f.close(); }
  }
});

for (const [name, width, height, colorScheme] of [
  ['desktop', 1440, 900, 'light'], ['mobile', 393, 852, 'light'],
  ['mobile-short', 390, 664, 'light'], ['dark', 1440, 900, 'dark'],
]) {
  test(`${name}: a long IPv6 address remains readable without horizontal page overflow`, async () => {
    const f = await fixture({width, height, colorScheme, lookup: ip => {
      const result = locatedReport(ip);
      result.network.as_name = 'Fixture Network Name ' + 'Long Network Organization '.repeat(12);
      return {json: result};
    }});
    try {
      await f.page.goto(origin + '/' + V6);
      await settled(f.page, V6, 85);
      await f.page.locator('.map .leaflet-tile-loaded').first().waitFor();
      assert.equal(await f.page.locator('#ipAddress').isVisible(), true);
      const dimensions = await f.page.evaluate(() => {
        const ip = document.querySelector('#ipAddress'), root = document.documentElement;
        const bounds = ip.getBoundingClientRect(), ring = document.querySelector('#score .ring').getBoundingClientRect();
        const toggle = document.querySelector('#scoreDetailsToggle').getBoundingClientRect();
        return {viewport: root.clientWidth, pageWidth: root.scrollWidth, height: innerHeight,
          left: bounds.left, right: bounds.right, ipTop: bounds.top, ipBottom: bounds.bottom,
          ringTop: ring.top, ringBottom: ring.bottom, toggleBottom: toggle.bottom,
          ipWidth: ip.clientWidth, ipContentWidth: ip.scrollWidth,
          dark: matchMedia('(prefers-color-scheme: dark)').matches};
      });
      assert.equal(dimensions.pageWidth, dimensions.viewport, `${width}px page must not scroll horizontally`);
      assert.ok(dimensions.left >= 0 && dimensions.right <= dimensions.viewport, 'the complete IP element must fit on screen');
      assert.ok(dimensions.ipContentWidth <= dimensions.ipWidth + 1, 'the IP must wrap or scale rather than clip inside its own element');
      assert.equal(dimensions.dark, colorScheme === 'dark');
      if (width <= 393) {
        assert.ok(dimensions.ipTop >= 0 && dimensions.ipBottom < dimensions.height,
          `${width}×${height}: the entire IP stays in the first screen`);
        assert.ok(dimensions.ringTop >= 0 && dimensions.ringBottom < dimensions.height,
          `${width}×${height}: the purity ring stays in the first screen even with a long IP and ASN name`);
        assert.ok(dimensions.toggleBottom < dimensions.height, 'the score detail action is available in the first screen');
      }
      await screenshot(f.page, name);
      if (name === 'mobile') {
        await openScoreDetails(f.page);
        const modal = await f.page.locator('#scoreDetails').evaluate(dialog => {
          const bounds = dialog.getBoundingClientRect(), root = document.documentElement;
          return {left: bounds.left, right: bounds.right, top: bounds.top, bottom: bounds.bottom,
            width: root.clientWidth, height: innerHeight, pageWidth: root.scrollWidth};
        });
        assert.ok(modal.left >= 0 && modal.right <= modal.width, 'the mobile dialog fits the viewport width');
        assert.ok(modal.top >= 0 && modal.bottom <= modal.height, 'long details scroll within the mobile dialog');
        assert.equal(modal.pageWidth, modal.width);
        await screenshot(f.page, 'details-mobile', {fullPage: false});
      }
      await onlyExpectedTraffic(f, {map: true});
    } finally { await f.close(); }
  });
}

test('residential verdict shows whether it is disputed, with reasons as plain text', async () => {
  const unsafe = '<img src=x onerror="window.__accessXSS=true">';
  const f = await fixture({lookup: ip => {
    const result = report(ip, 75);
    result.verdict = {type: 'residential', type_label: '家庭宽带', label: '家庭宽带 · 存疑', confidence: 'low', evidence: [],
      access: {status: 'disputed', label: '家宽存疑', reasons: ['IPinfo Blackbox 判定为机房', unsafe]}};
    return {json: result};
  }});
  try {
    await f.page.goto(origin + '/');
    await f.page.waitForSelector('#accessCheck');
    assert.equal((await f.page.textContent('#accessCheck')).trim(), '家宽存疑');
    assert.match(await f.page.textContent('.v-label'), /存疑/);
    assert.equal(await f.page.getAttribute('#accessCheck', 'title'), 'IPinfo Blackbox 判定为机房；' + unsafe);
    assert.equal(await f.page.evaluate(() => window.__accessXSS), undefined);
    if (process.env.SHOT) await f.page.screenshot({path: process.env.SHOT});
  } finally { await f.close(); }
});

test('a location settled by the server is not outvoted by the sources it overruled', async () => {
  const sources = ['ip-api.com', 'ipwho.is', 'ipinfo.io'].map(source =>
    ({source, country: '德国', country_code: 'DE', region: 'Hesse', city: 'Frankfurt'}));
  let basis = 'geofeed';
  const f = await fixture({lookup: ip => ({json: {...report(ip, 90), geo_sources: sources,
    geo: {country: '德国', country_code: 'DE', region: 'Berlin', city: 'Berlin', basis}}})});
  try {
    await f.page.goto(origin + '/');
    await f.page.waitForSelector('.best-loc');
    assert.match(await f.page.textContent('.best-loc'), /Berlin/);
    basis = undefined;
    await submit(f.page, TARGET);
    await textIs(f.page, '#ipAddress', TARGET);
    await f.page.waitForFunction(() => /Frankfurt/.test(document.querySelector('.best-loc')?.textContent));
  } finally { await f.close(); }
});

test('human-vs-bot traffic ratio, multi-dimensional network audit and live visitor probe render safely', async () => {
  const unsafe = '<img src=x onerror="window.__trafficXSS=true">';
  const f = await fixture({lookup: ip => {
    const result = report(ip, 62);
    result.verdict = {type: 'hosting', type_label: '机房', label: '机房 · 租赁网段', confidence: 'high',
      usage: ['leased'], usage_labels: ['租赁网段']};
    result.flags = {is_hosting: true, is_leased: true};
    result.network = {
      ...result.network,
      asn: 906,
      as_name: 'DMIT Cloud Services',
      as_type_label: 'backbone（骨干网）',
      as_ipv4_count: 91136,
      as_prefixes_v4: 230,
      as_prefixes_v6: 42,
      as_created: '2022-06-10',
      registrant: 'Private Customer',
      rdns: ['Host-By.DMIT.com'],
      fcrdns: true,
      rpki: '有效',
      peeringdb: {info_traffic: '500-1000Gbps', info_ratio: 'Heavy Outbound'},
    };
    result.traffic = {
      mode: 'radar',
      source: 'Cloudflare Radar',
      window: '7d',
      asn: 906,
      human_pct: 31.7,
      bot_pct: 68.3,
      desktop_pct: 61.5,
      mobile_pct: 38.5,
      level: '机器偏多',
      tone: 'poor',
      note: 'Cloudflare Radar 观测 AS906 近 7 天 HTTP 请求人机占比',
      bot_signals: ['StopForumSpam 记录垃圾注册/表单提交 3 次', unsafe],
      request_probe: {
        verdict: 'human_browser',
        label: '标准浏览器真人交互',
        human_share: 94,
        automation_share: 6,
        proto: 'HTTP/2.0',
        client_family: 'Chromium / Chrome',
        checks: [{name: '客户端标识', status: 'pass', detail: '标准浏览器标识 ' + unsafe}],
      },
    };
    result.audit = {
      neighbor: {prefix: '69.63.223.0/24', flagged: 12, total: 256, density_pct: 4.7, level: '轻度连带', categories: ['公开代理']},
      lease: {leased: true, broker: 'IPXO', detail: '商业租赁网段 ' + unsafe},
      flow: {traffic_ratio: 'Heavy Outbound', ratio_label: '重度出向', masquerade: true, detail: '出向流量异常'},
      activity: {spam_reports: 3, dshield_packets: 28, dshield_targets: 4, otx_pulses: 2, tor_neighbors: 1},
      risk_summary: '存在代理或租赁特征',
      risk_tone: 'warn',
      abuse_level: '纯净',
      abuse_tone: 'good',
      honeypot_status: '纯净',
      honeypot_tone: 'good',
      scenarios: [
        {id: 'tiktok', name: 'TikTok', score: 6, max: 10, status: '可用', tone: 'warn', detail: '机房网段可用'},
        {id: 'social', name: '社媒运营', score: 6, max: 10, status: '可用', tone: 'warn', detail: '机房网段可用'},
        {id: 'ai', name: 'AI 应用', score: 7, max: 10, status: '可以尝试', tone: 'warn', detail: '原生机房段'},
        {id: 'shield', name: '免盾浏览', score: 7, max: 10, status: '可用', tone: 'warn', detail: '未见黑名单'},
      ],
    };
    return {json: result};
  }});
  try {
    await f.page.goto(origin);
    await settled(f.page, SELF, 62);
    // 62 must show amber "一般" (data-tone="fair") rather than green "良好".
    await textIs(f.page, '#scoreLevel', '一般');
    assert.equal(await f.page.locator('#score .ring').getAttribute('data-tone'), 'fair');
    assert.equal(await f.page.locator('#result .spectrum-row').count(), 0);
    assert.equal(await f.page.locator('.hb-bar:not(.dev)').count(), 1, 'human/bot bar renders once inside #result without duplication');
    const ringColor = await f.page.locator('#scoreValue').evaluate(el => getComputedStyle(el).color);
    assert.notEqual(ringColor, 'rgb(21, 128, 61)', '62 must not render in healthy green');

    // Single best-matching location in #result without listing multiple raw provider names
    const summaryBody = await f.page.locator('#result .summary-body').innerText();
    assert.doesNotMatch(summaryBody, /Merged-IP|DB-IP City Lite|IP2Location\.io/);

    const vtText = await f.page.locator('#result #verdictTraffic').innerText();
    assert.match(vtText, /人机流量/);
    assert.match(vtText, /人类 31\.7%/);
    assert.match(vtText, /机器 68\.3%/);
    assert.match(vtText, /机器偏多/);
    assert.match(vtText, /桌面端 61\.5%/);
    assert.match(vtText, /移动端 38\.5%/);

    const scenarioText = await f.page.locator('#scenarioCard').innerText();
    assert.match(scenarioText, /业务场景可用性参考/);
    assert.match(scenarioText, /TikTok/);
    assert.match(scenarioText, /AI 应用/);
    assert.match(scenarioText, /可以尝试/);
    assert.match(scenarioText, /原生机房段/);

    const secText = await f.page.locator('#securityCard').innerText();
    assert.match(secText, /风险与技术核验/);
    assert.match(secText, /未检测到/);
    assert.match(secText, /IPXO/);
    assert.match(secText, /疑似伪家宽/);
    assert.ok(secText.includes(unsafe), 'untrusted strings render as literal text');

    const subnetText = await f.page.locator('#subnetCard').innerText();
    assert.match(subnetText, /IP 黑名单与同段脏邻居/);
    assert.match(subnetText, /同段脏邻居 \(\/24\)/);
    assert.match(subnetText, /DNSBL 黑名单/);
    assert.match(subnetText, /69\.63\.223\.0\/24/);
    assert.match(subnetText, /轻度连带/);
    assert.match(subnetText, /脏邻居 12 \/ 256/);
    assert.match(subnetText, /28 包/);

    const netText = await f.page.locator('#network').innerText();
    assert.match(netText, /backbone（骨干网）/);
    assert.match(netText, /91,136/);
    assert.match(netText, /500-1000Gbps/);
    assert.match(netText, /2022-06-10/);
    assert.match(netText, /Private Customer/);
    assert.match(netText, /Host-By\.DMIT\.com/);
    assert.match(netText, /Valid（路由源验证有效）/);

    const wbText = await f.page.locator('#workbenchCard').innerText();
    assert.match(wbText, /实时连通与终端接口/);
    assert.match(wbText, /终端命令与 JSON 接口/);
    assert.doesNotMatch(wbText, /\/1\.1\.1\.1/, 'CLI curl snippets must not append the visitor IP');

    assert.equal(await f.page.evaluate(() => window.__trafficXSS), undefined);
    await screenshot(f.page, 'traffic-audit');
    await onlyExpectedTraffic(f);
  } finally { await f.close(); }
});

test('on-demand connection & 443 Reality probe runs inline only after user click and clears on new lookup', async () => {
  const f = await fixture();
  try {
    let probeHits = 0;
    await f.page.route('**/api/probe*', async route => {
      probeHits++;
      await route.fulfill({
        json: {
          ip: SELF,
          version: 4,
          queried_at: '2026-11-25T12:00:00Z',
          request_probe: {
            verdict: 'human_browser',
            label: '标准浏览器真人交互',
            human_share: 95,
            automation_share: 5,
            proto: 'HTTP/2.0',
            client_family: 'Chromium / Chrome',
            checks: [{name: '客户端标识', status: 'pass', detail: '标准浏览器'}],
          },
          tls443: {
            probed: true,
            port_open: true,
            tls_active: true,
            tls_version: 'TLS 1.3',
            subject_cn: 'www.microsoft.com',
            sans: ['www.microsoft.com'],
            reality_suspect: true,
            reality_brand: 'Microsoft / Bing',
            reality_domain: 'www.microsoft.com',
            verdict: 'reality_suspect',
            detail: '非 Microsoft / Bing 官方自治系统却返回其有效域名证书（www.microsoft.com），疑似 VLESS-Reality 借证伪装节点',
            rtt_ms: 19,
          },
        },
      });
    });

    await f.page.goto(origin);
    await settled(f.page, SELF, 85);
    assert.equal(probeHits, 0, 'active probe must never fire automatically on page load');
    assert.equal((await f.page.locator('#probeInlineBody').textContent()).trim(), '');
    assert.equal(f.requests.some(({url}) => /connection\.js/.test(url.pathname)), false);

    // Stub IPConnection right before clicking so no real STUN or external probe runs.
    await f.page.evaluate(() => {
      window.IPConnection = {
        async collect({onUpdate}) {
          const snap = {
            startedAt: '2026-11-25T12:00:00Z',
            finishedAt: '2026-11-25T12:00:01Z',
            environment: {timeZone: 'Asia/Shanghai', offsetMinutes: 480, languages: ['zh-CN']},
            probes: [
              {id: 'site', label: '本站观察', status: 'ok', data: {ip: '1.1.1.1', version: 4}},
              {id: 'cf', label: 'Cloudflare', status: 'ok', ms: 0, data: {ip: '1.1.1.1', loc: 'HK', colo: 'HKG', http: 'h3', tls: 'TLSv1.3'}},
              {id: 'rtc', label: 'WebRTC / STUN', status: 'ok', data: {publicIPs: [], localIPs: [], mdns: true}},
            ],
          };
          if (onUpdate) onUpdate(snap);
          return snap;
        },
        analyze() {
          return [{id: 'rtc-local', level: 'info', title: 'WebRTC 仅观测到 mDNS 候选', detail: '未见公网旁路候选'}];
        },
      };
    });

    await f.page.locator('#deepProbeBtn').click();
    await f.page.locator('#probeInlineBody').getByText('疑似 Reality 借证伪装', {exact: true}).waitFor();
    assert.equal(probeHits, 1);
    const inlineText = await f.page.locator('#probeInlineBody').innerText();
    assert.match(inlineText, /www\.microsoft\.com/);
    assert.match(inlineText, /当前访客实时人机特征核验/);
    assert.match(inlineText, /WebRTC 仅观测到 mDNS 候选/);
    assert.match(inlineText, /h3 · TLSv1.3.*0 ms/);
    assert.match(inlineText, /共 3 项 · 完成 3/);
    assert.doesNotMatch(inlineText, /真人终端特征 \d+%/);
    await screenshot(f.page, 'probe-inline');

    // Navigating to another IP clears the inline probe workbench.
    await f.page.locator('#qi').evaluate((input, ip) => {
      input.value = ip;
      input.form.requestSubmit();
    }, TARGET);
    await settled(f.page, TARGET, 42);
    assert.equal((await f.page.locator('#probeInlineBody').textContent()).trim(), '');
  } finally { await f.close(); }
});

test('client tab stays local, refresh skips TLS, and search operation IDs are separate', async () => {
  const f = await fixture({width: 390, height: 844});
  try {
    await f.page.goto(origin + '/#client');
    await f.page.getByText('设备与视口', {exact: true}).waitFor();
    assert.equal(await f.page.evaluate(() => document.documentElement.scrollWidth), 390);
    assert.equal(f.lookups().length, 0);
    assert.equal(f.ipRequests().length, 0);
    assert.deepEqual(f.external, []);
    assert.equal(f.requests.some(r => /connection\.js|\/api\/probe/.test(r.url.pathname)), false);

    await f.page.getByRole('button', {name: '测试本站存储'}).click();
    await f.page.getByText('IndexedDB', {exact: true}).waitFor();
    const leftovers = await f.page.evaluate(async () => [
      ...Object.keys(localStorage), ...Object.keys(sessionStorage), ...(await indexedDB.databases()).map(db => db.name),
    ].filter(name => name.startsWith('ip-check-')));
    assert.deepEqual(leftovers, []);
    await f.page.getByRole('button', {name: /测量本站稳定性/}).click();
    await f.page.getByText('5 / 5', {exact: true}).waitFor();
    assert.equal(f.ipRequests().length, 5);
    assert.deepEqual(f.external, []);
    await f.page.setViewportSize({width: 360, height: 800});
    await f.page.locator('dt:has-text("布局视口") + dd').filter({hasText: '360 × 800'}).waitFor();
    await f.page.getByRole('button', {name: '更新本机读数'}).click();
    assert.equal(await f.page.getByText('5 / 5', {exact: true}).count(), 1);
    assert.equal(f.ipRequests().length, 5);
    assert.equal(await f.page.evaluate(() => document.documentElement.scrollWidth), 360);
    await screenshot(f.page, 'client-mobile');
    await f.page.setViewportSize({width: 320, height: 640});
    assert.equal(await f.page.evaluate(() => document.documentElement.scrollWidth), 320);
    await f.page.setViewportSize({width: 390, height: 844});

    await f.page.locator('a[data-nav]').first().click();
    await settled(f.page, SELF, 85);
    const beforeTab = f.lookups().length;
    await f.page.locator('#clientTab').click();
    await f.page.getByText('设备与视口', {exact: true}).waitFor();
    assert.equal(f.lookups().length, beforeTab, 'opening the client tab must not run another lookup');

    let probeURL;
    await f.page.route('**/api/probe*', async route => {
      probeURL = new URL(route.request().url());
      await route.fulfill({json: {request_probe: {info: {source: 'proxy', http: 'HTTP/3.0', tls: 'TLSv1.3'}, proto: 'HTTP/1.1'}}});
    });
    await f.page.getByRole('button', {name: /刷新本站握手/}).click();
    await f.page.getByText('HTTP/3.0 · TLSv1.3').waitFor();
    assert.equal(probeURL.search, '?tls=0');
    assert.equal(await f.page.evaluate(() => window.__uiProbeCalls), 0);

    await f.page.locator('#me').click();
    await settled(f.page, SELF, 85);
    await f.page.locator('#clientTab').click();
    await f.page.getByText('最近一次 IP 查询', {exact: true}).waitFor();
    await f.page.locator('#me').click();
    await settled(f.page, SELF, 85);
    const ids = f.lookups().map(x => x.headers['x-lookup-id']);
    assert.equal(ids.length, 6);
    assert.match(ids[0], /^[a-f0-9]{32}$/);
    assert.equal(ids[0], ids[1]);
    assert.equal(ids[2], ids[3]);
    assert.equal(ids[4], ids[5]);
    assert.notEqual(ids[0], ids[2]);
    assert.notEqual(ids[2], ids[4]);
    await f.page.goBack();
    await f.page.getByRole('heading', {name: '我的客户端', exact: true}).waitFor();
    await f.page.goForward();
    await settled(f.page, SELF, 85);
    const calls = await f.page.evaluate(() => window.__uiFetches.filter(r => r.url.includes('/api/lookup?')).length);
    assert.equal(calls, 8, 'back and forward should issue one fast/full pair');
    assert.deepEqual(f.errors, []);
  } finally { await f.close(); }
});

test('local diagnostics isolate storage restrictions, interrupted measurements and late probe results', async () => {
  const f = await fixture({width: 360, height: 800, colorScheme: 'dark'});
  const delayed = deferred();
  try {
    await f.page.addInitScript(() => {
      Object.defineProperty(window, 'indexedDB', {get() { throw new DOMException('blocked', 'SecurityError'); }});
      window.IPConnection = {
        collect({signal, onUpdate}) {
          const probes = [
            {id: 'site', label: '本站观察', status: 'ok', data: {ip: '192.0.2.12'}, ms: 5},
            {id: 'v6', label: 'IPv6', status: 'pending'},
          ];
          onUpdate({probes});
          return new Promise(resolve => signal.addEventListener('abort', () => {
            window.__probeAborted = true;
            probes[1].status = 'error';
            probes[1].error = 'late-result';
            onUpdate({probes});
            resolve();
          }));
        },
        analyze() { return []; },
      };
    });
    let hits = 0;
    await f.page.route('**/api/ip', async route => {
      if (++hits === 1) return route.fulfill({status: 503, json: {}});
      if (hits === 2) return route.fulfill({json: {ip: SELF}});
      await delayed.promise;
      await route.abort().catch(() => {});
    });
    await f.page.goto(origin + '/#client');
    await f.page.getByRole('button', {name: '测试本站存储'}).click();
    await f.page.locator('dt:has-text("IndexedDB") + dd').filter({hasText: '不可用'}).waitFor();
    assert.equal(await f.page.locator('dt:has-text("localStorage") + dd').textContent(), '是');
    await f.page.getByRole('button', {name: /测量本站稳定性/}).click();
    await f.page.getByText(/第 3 \/ 5 次请求/).waitFor();
    await f.page.getByRole('button', {name: '停止测量'}).click();
    await f.page.getByText('1 / 2', {exact: true}).waitFor();
    assert.match(await f.page.locator('.client-action').filter({hasText: '逐次结果'}).innerText(), /HTTP 503 · .*ms/);
    assert.equal(hits, 3);
    await f.page.getByRole('button', {name: '多目标联测'}).click();
    await f.page.getByRole('button', {name: '停止检测'}).click();
    assert.equal(await f.page.evaluate(() => window.__probeAborted), true);
    const body = await f.page.locator('#probeInlineBody').innerText();
    assert.match(body, /取消 1/);
    assert.match(body, /192\.0\.2\.12/);
    assert.doesNotMatch(body, /探测中|late-result/);
    assert.equal(f.requests.some(r => r.url.pathname === '/api/probe'), false);
    await f.page.getByRole('button', {name: '清空结果'}).click();
    assert.equal(await f.page.locator('#probeInlineBody').textContent(), '');
    assert.deepEqual(f.external, []);
    assert.deepEqual(f.errors, []);
  } finally { delayed.resolve(); await f.close(); }
});
