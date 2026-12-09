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
  return error.message.match(/(?:net::)?ERR_[A-Z_]+/)?.[0] ?? error.name;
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

async function inspect(page, readApi) {
  let evidence;
  for (let attempt = 0; attempt < 30; attempt++) {
    try {
      evidence = await page.evaluate(() => {
        const text = document.body?.innerText ?? '';
        return {
          dashboardPage: location.hostname === 'nav.titanyung.top' && /小錢袋|小钱袋|TitanYung/i.test(document.title),
          readyState: document.readyState,
          systemStatus: /系统状态|系統狀態/.test(text),
          groupLabels: ['内网地址', '其他工具', '个人任务管理系统', '需求池'].filter(label => text.includes(label)),
          loginVisible: Boolean(document.querySelector('input[type="password"]')),
          dashboardTextLength: text.length
        };
      });
      if (evidence.groupLabels.length >= 2) break;
    } catch {}
    await delay(900);
  }
  return {evidence, ...readApi()};
}

async function checkApp() {
  const app = await chromium.connectOverCDP(process.env.TASK_WEBVIEW2_LOCAL_CDP, {timeout: 28000});
  try {
    const context = app.contexts()[0];
    const readApi = observeApi(context);
    let home;
    for (let attempt = 0; attempt < 45 && !home; attempt++) {
      home = context.pages().find(page => page.url() === workbench);
      if (!home) await delay(400);
    }
    if (!home) return {version: app.version(), error: 'workbench-unavailable'};

    const link = home.locator('a[href^="https://nav.titanyung.top"]').first();
    if (!(await link.count())) return {version: app.version(), error: 'dashboard-link-missing'};
    const opening = context.waitForEvent('page', {timeout: 17000});
    await link.click({timeout: 8000});
    const popup = await opening;
    const observed = await inspect(popup, readApi);
    return {version: app.version(), workbenchPreserved: home.url() === workbench, separatePage: popup !== home, ...observed};
  } finally {
    await app.close();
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
    return {version: browser.version(), httpStatus, navigationError, ...await inspect(page, readApi)};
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
