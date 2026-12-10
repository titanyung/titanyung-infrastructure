'use strict';

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { createServer } = require('node:http');
const { mkdtemp, readFile, realpath, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');

const browserBudget = 80_000;
const browserCloseBudget = 4_000;
const webViewBudget = 90_000;

class ProbeTimeoutError extends Error {
  constructor() {
    super('The probe exceeded its deadline.');
    this.name = 'ProbeTimeoutError';
  }
}

function timeLeft(deadline) {
  const remaining = Math.ceil(deadline - performance.now());
  if (remaining <= 0) throw new ProbeTimeoutError();
  return remaining;
}

async function beforeDeadline(deadline, start) {
  const remaining = timeLeft(deadline);
  let timer;
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new ProbeTimeoutError()), remaining);
    });
    return await Promise.race([start(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function safeError(phase, error) {
  const name = /^[a-zA-Z0-9]+Error$/.test(error?.name) ? error.name : 'Error';
  const result = { phase, name };
  if (/^[A-Z0-9_]+$/.test(error?.code)) result.code = error.code;
  return result;
}

function print(result) {
  console.log('BROWSER_MATRIX ' + JSON.stringify(result));
}

function assetType(name) {
  if (name === 'probe.html') return 'text/html; charset=utf-8';
  if (name === 'clear.mp4') return 'video/mp4';
  if (name.endsWith('.js')) return 'text/javascript; charset=utf-8';
  if (name.endsWith('.css')) return 'text/css; charset=utf-8';
  return null;
}

async function startFixture(directory) {
  const root = await realpath(directory);
  const probeFile = await realpath(path.join(root, 'probe.html'));
  if (path.dirname(probeFile) !== root) throw new Error('Probe file must be in the fixture directory.');
  const probe = await readFile(probeFile);

  const server = createServer(async (request, response) => {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.writeHead(405, { Allow: 'GET, HEAD' }).end();
      return;
    }

    const route = request.url.split('?', 1)[0];
    const name = route === '/' ? 'probe.html' : route.slice(1);
    const type = assetType(name);
    if (!type || !/^\/[a-zA-Z0-9_.-]*$/.test(route)) {
      response.writeHead(404).end();
      return;
    }

    let data;
    try {
      if (name === 'probe.html') {
        data = probe;
      } else {
        const file = await realpath(path.join(root, name));
        if (path.dirname(file) !== root) throw new Error('This asset is outside the fixture directory.');
        data = await readFile(file);
      }
    } catch {
      response.writeHead(404).end();
      return;
    }

    response.writeHead(200, {
      'Content-Type': type,
      'Content-Length': data.length,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }).end(request.method === 'HEAD' ? undefined : data);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}

async function checkBrowser(label, url, options = {}) {
  const result = { browser: label, version: null };
  const deadline = performance.now() + browserBudget;
  const workDeadline = deadline - browserCloseBudget;
  let directory;
  let context;
  let phase = 'launch';
  try {
    directory = await mkdtemp(path.join(tmpdir(), 'tvb-browser-media-'));
    context = await chromium.launchPersistentContext(directory, {
      ...options,
      headless: false,
      chromiumSandbox: true,
      ignoreDefaultArgs: ['--disable-component-update'],
      timeout: timeLeft(workDeadline)
    });
    result.version = context.browser()?.version() ?? null;
    phase = 'new-page';
    const page = context.pages()[0] ?? await beforeDeadline(workDeadline, () => context.newPage());
    phase = 'navigate';
    const response = await page.goto(url, {
      waitUntil: 'domcontentloaded',
      timeout: timeLeft(workDeadline)
    });
    if (!response?.ok()) {
      result.error = { phase, name: 'FixtureNavigationError', status: response?.status() ?? null };
      return result;
    }
    phase = 'report';
    await page.waitForFunction(() => typeof window.mediaReport?.then === 'function', undefined, {
      timeout: timeLeft(workDeadline)
    });
    result.report = await beforeDeadline(workDeadline, () => page.evaluate(() => window.mediaReport));
    if (!result.report || typeof result.report !== 'object' || Array.isArray(result.report)) {
      result.error = { phase, name: 'InvalidReportError' };
    }
  } catch (error) {
    result.error = safeError(phase, error);
  } finally {
    if (context) {
      try {
        await beforeDeadline(deadline, () => context.close());
      } catch (error) {
        result.closeError = safeError('close', error);
      }
    }
    if (directory) {
      try {
        await rm(directory, { recursive: true, force: true });
      } catch (error) {
        result.cleanupError = safeError('cleanup', error);
      }
    }
  }
  return result;
}

async function checkWebView(app, url) {
  const result = { browser: 'webview2', runtimeVersion: null };
  if (process.platform !== 'win32' || !path.isAbsolute(app)) {
    result.error = { phase: 'launch', name: 'InvalidAppPathError' };
    return result;
  }

  let directory;
  let child;
  let phase = 'prepare';
  const deadline = performance.now() + webViewBudget;
  try {
    directory = await mkdtemp(path.join(tmpdir(), 'task-media-probe-'));
    const output = path.join(directory, 'report.json');
    phase = 'launch';
    child = spawn(app, [], {
      env: {
        ...process.env,
        TASK_MEDIA_PROBE_URL: url,
        TASK_MEDIA_PROBE_OUTPUT: output
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    child.stdout.resume();
    child.stderr.resume();
    const [exitCode, signal] = await beforeDeadline(deadline, () => once(child, 'exit'));
    phase = 'report';
    let receipt;
    try {
      const data = await readFile(output, 'utf8');
      receipt = JSON.parse(data.replace(/^\uFEFF/, ''));
      if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
        throw new TypeError('Expected an object report.');
      }
      result.runtimeVersion = receipt.runtimeVersion ?? null;
      result.report = receipt.report;
      if (receipt.error) result.error = receipt.error;
    } catch (error) {
      result.error = safeError(phase, error);
    }
    if (exitCode !== 0 || signal) {
      result.processError = { phase: 'exit', exitCode, signal };
    }
  } catch (error) {
    result.error = safeError(phase, error);
    if (child?.exitCode === null && child.signalCode === null) child.kill();
  } finally {
    if (directory) {
      try {
        await rm(directory, { recursive: true, force: true });
      } catch (error) {
        result.closeError = safeError('cleanup', error);
      }
    }
  }
  return result;
}

async function main() {
  const [, , fixtureDirectory, webViewApp] = process.argv;
  if (!fixtureDirectory) throw new TypeError('Pass the fixture directory as the first argument.');
  const server = await startFixture(fixtureDirectory);
  try {
    const url = `http://127.0.0.1:${server.address().port}/probe.html`;
    print(await checkBrowser('chrome', url, { channel: 'chrome' }));
    print(await checkBrowser('chromium', url));
    if (webViewApp) print(await checkWebView(webViewApp, url));
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

main().catch(error => {
  print({ error: safeError('fixture', error) });
  process.exitCode = 1;
});
