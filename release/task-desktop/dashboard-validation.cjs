const {setTimeout: delay} = require('node:timers/promises');
const {chromium} = require('playwright-core');

const dashboard = 'https://nav.titanyung.top/';
const workbench = 'https://task.titanyung.top/';

function publicApiPath(address) {
  const url = new URL(address);
  return url.origin === new URL(dashboard).origin && /^\/api\/[a-z][a-z/-]{1,80}$/i.test(url.pathname)
    ? url.pathname : null;
}

function errorKind(error) {
  return error.message.match(/(?:net::)?ERR_[A-Z_]+/)?.[0] ??
    error.message.match(/Protocol error \([\w.]+\): [\w .-]{1,100}/)?.[0] ?? error.name;
}

function observeApi(context) {
  const responses = new Map();
  const failed = new Map();
  context.on('response', async response => {
    const path = publicApiPath(response.url());
    if (!path) return;
    const status = response.status();
    const row = {path, status};
    responses.set(path, row);
    if (response.headers()['content-type']?.includes('json')) {
      try {
        const body = await response.json();
        if (Number.isFinite(body?.code)) row.code = body.code;
        const collection = Array.isArray(body?.data) ? body.data : body?.data?.list;
        if (Array.isArray(collection)) row.items = collection.length;
      } catch {}
    }
  });
  context.on('requestfailed', request => {
    const path = publicApiPath(request.url());
    if (path) failed.set(path, {path, error: request.failure()?.errorText.match(/ERR_[A-Z_]+/)?.[0] ?? 'request-failed'});
  });
  return () => ({responses: [...responses.values()], failed: [...failed.values()]});
}

function collectEvidence() {
  const text = document.body?.innerText ?? '';
  const title = document.title;
  const metadata = {vendorDefaultTitle: /Sun[- ]?Panel/i.test(title), configuredTitle: /小錢袋|小钱袋|TitanYung/i.test(title)};
  return {
    providerOrigin: location.hostname === 'nav.titanyung.top',
    route: /^\/(?:[a-z/-]{0,32})$/i.test(location.pathname) ? location.pathname : 'other',
    ...metadata,
    readyState: document.readyState,
    systemStatus: /系统状态|系統狀態/.test(text),
    groupLabels: ['内网地址', '其他工具', '个人任务管理系统', '需求池'].filter(label => text.includes(label)),
    loginVisible: Boolean(document.querySelector('input[type="password"]')),
    dashboardTextLength: text.length,
    blockedNotice: /禁止访问|拒绝访问|維護中|维护中|access denied|checking your browser/i.test(text)
  };
}

async function inspect(readPage, readApi) {
  let evidence;
  for (let attempt = 0; attempt < 30; attempt++) {
    try {
      evidence = await readPage();
      if (evidence.groupLabels.length >= 2) break;
    } catch {}
    await delay(900);
  }
  return {evidence, ...readApi()};
}

async function connectPage(endpoint) {
  const socket = new WebSocket(endpoint);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, {once: true});
    socket.addEventListener('error', () => reject(new Error('CDP websocket unavailable')), {once: true});
  });
  let sequence = 0;
  const pending = new Map();
  const events = new Map();
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    if (message.method) events.get(message.method)?.(message.params);
    const command = pending.get(message.id);
    if (!command) return;
    clearTimeout(command.timer);
    pending.delete(message.id);
    if (message.error) command.reject(new Error(`Protocol error (${command.method}): ${message.error.message}`));
    else command.resolve(message.result);
  });
  return {
    close: () => socket.close(),
    on: (method, handler) => events.set(method, handler),
    send(method, params = {}) {
      const id = ++sequence;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`CDP command timed out: ${method}`));
        }, 7000);
        pending.set(id, {method, resolve, reject, timer});
        socket.send(JSON.stringify({id, method, params}));
      });
    }
  };
}

async function localCdp(route) {
  const response = await fetch(process.env.TASK_WEBVIEW2_LOCAL_CDP + route, {signal: AbortSignal.timeout(2000)});
  if (!response.ok) throw new Error(`CDP HTTP ${response.status}`);
  return response.json();
}

async function waitForTarget(predicate) {
  for (let attempt = 0; attempt < 55; attempt++) {
    try {
      const target = (await localCdp('/json/list')).find(entry => entry.type === 'page' && predicate(entry));
      if (target) return target;
    } catch {}
    await delay(400);
  }
}

function observeCdpApi(cdp) {
  const responses = new Map();
  const requests = new Map();
  const bodies = new Map();
  const failed = new Map();
  cdp.on('Network.requestWillBeSent', event => {
    const path = publicApiPath(event.request.url);
    if (path) requests.set(event.requestId, path);
  });
  cdp.on('Network.responseReceived', event => {
    const path = publicApiPath(event.response.url);
    if (!path) return;
    const row = {path, status: event.response.status};
    responses.set(path, row);
    if (event.response.mimeType.includes('json')) bodies.set(event.requestId, row);
  });
  cdp.on('Network.loadingFailed', event => {
    const path = requests.get(event.requestId);
    if (path) failed.set(path, {path, error: event.errorText.match(/ERR_[A-Z_]+/)?.[0] ?? 'request-failed'});
  });
  cdp.on('Network.loadingFinished', async event => {
    const row = bodies.get(event.requestId);
    if (!row) return;
    try {
      const result = await cdp.send('Network.getResponseBody', {requestId: event.requestId});
      const body = JSON.parse(result.body);
      if (Number.isFinite(body?.code)) row.code = body.code;
      const collection = Array.isArray(body?.data) ? body.data : body?.data?.list;
      if (Array.isArray(collection)) row.items = collection.length;
    } catch {}
  });
  return () => ({responses: [...responses.values()], failed: [...failed.values()]});
}

async function checkApp() {
  const home = await waitForTarget(entry => entry.url === workbench);
  if (!home) {
    try { await localCdp('/json/version'); } catch { return {error: 'local-cdp-unavailable'}; }
    return {error: 'workbench-target-unavailable'};
  }
  const version = (await localCdp('/json/version')).Browser;
  const root = await connectPage(home.webSocketDebuggerUrl);
  try {
    let clicked = false;
    for (let attempt = 0; attempt < 25 && !clicked; attempt++) {
      const expression = `(() => { const link = document.querySelector('a[href^="https://nav.titanyung.top"]'); if (!link) return false; link.click(); return true; })()`;
      clicked = (await root.send('Runtime.evaluate', {expression, returnByValue: true, userGesture: true})).result.value;
      if (!clicked) await delay(500);
    }
    if (!clicked) return {version, error: 'dashboard-link-missing'};
    const popup = await waitForTarget(entry => entry.id !== home.id && entry.url.startsWith(dashboard));
    if (!popup) return {version, error: 'dashboard-window-unavailable'};
    const page = await connectPage(popup.webSocketDebuggerUrl);
    try {
      const readApi = observeCdpApi(page);
      await page.send('Network.enable');
      await page.send('Page.enable');
      await page.send('Page.reload', {ignoreCache: true});
      const observed = await inspect(async () => (await page.send('Runtime.evaluate', {
        expression: `(${collectEvidence.toString()})()`, returnByValue: true
      })).result.value, readApi);
      const targets = await localCdp('/json/list');
      return {version, workbenchPreserved: targets.some(entry => entry.id === home.id && entry.url === workbench), separatePage: true, ...observed};
    } finally {
      page.close();
    }
  } finally {
    root.close();
  }
}

async function checkChrome() {
  const browser = await chromium.launch({executablePath: process.env.TASK_CHROME, headless: false, chromiumSandbox: true});
  try {
    const context = await browser.newContext();
    const readApi = observeApi(context);
    const page = await context.newPage();
    let httpStatus;
    let navigationError;
    try {
      httpStatus = (await page.goto(dashboard, {waitUntil: 'domcontentloaded', timeout: 18000}))?.status();
    } catch (error) {
      navigationError = errorKind(error);
    }
    return {version: browser.version(), httpStatus, navigationError, ...await inspect(() => page.evaluate(collectEvidence), readApi)};
  } finally {
    await browser.close();
  }
}

(async () => {
  const tests = {preview: checkApp, chrome: checkChrome};
  const output = {};
  for (const [name, test] of Object.entries(tests)) {
    try {
      output[name] = await test();
    } catch (error) {
      output[name] = {error: errorKind(error)};
    }
  }
  console.log('DASHBOARD_COMPARISON ' + JSON.stringify(output));
})();
