'use strict';

const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const http = require('node:http');
const {once} = require('node:events');
const assert = require('node:assert/strict');
const {pathToFileURL} = require('node:url');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const taskUrl = 'https://task.titanyung.top/';
const jadeUrl = 'https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/';

async function startServer(content) {
  const server = http.createServer((request, response) => {
    if (request.url === '/favicon.ico') return response.writeHead(204).end();
    response.writeHead(200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'});
    response.end(content);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {server, url: 'http://127.0.0.1:' + server.address().port + '/'};
}

async function waitFor(check, label) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const value = await check();
    if (value) return value;
    await delay(250);
  }
  throw new Error('Timed out waiting for ' + label);
}

async function connectDebugger(socketUrl) {
  const socket = new WebSocket(socketUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, {once: true});
    socket.addEventListener('error', reject, {once: true});
  });
  let sequence = 0;
  const pending = new Map();
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    const callback = pending.get(message.id);
    if (!callback) return;
    pending.delete(message.id);
    clearTimeout(callback.timer);
    if (message.error) callback.reject(new Error(message.error.message));
    else callback.resolve(message.result);
  });
  return {
    close() { socket.close(); },
    send(method, params = {}, sessionId) {
      const id = ++sequence;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error('Chrome DevTools command timed out: ' + method));
        }, 8000);
        pending.set(id, {resolve, reject, timer});
        socket.send(JSON.stringify({id, method, params, sessionId}));
      });
    }
  };
}

async function main() {
  const page = await startServer('<!doctype html><title>Local navigation test</title>');
  const install = process.env.TASK_CHROME_PREVIEW_INSTALL;
  const profile = process.env.TASK_CHROME_PREVIEW_PROFILE;
  const input = pathToFileURL(path.join(install, 'preview.html')).href;
  const launcher = path.join(install, 'Titanyung-Task-Chrome-Preview.exe');

  // Start only the isolated test profile with loopback debugging. Invoking the
  // installed launcher exercises its shipped arguments against that profile.
  const chrome = spawn(process.env.TASK_CHROME, [
    '--user-data-dir=' + profile,
    '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
    '--no-first-run', '--disable-background-networking', '--disable-sync',
    page.url + '?initial'
  ], {stdio: 'ignore'});
  let startError;
  chrome.on('error', error => { startError = error; });
  let cdp;
  try {
    const endpoint = await waitFor(async () => {
      if (startError) throw startError;
      try {
        const [port, route] = (await fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).trim().split(/\r?\n/);
        if (!/^\d+$/.test(port) || !route?.startsWith('/devtools/browser/')) return null;
        return 'ws://127.0.0.1:' + port + route;
      } catch (error) {
        if (!['ENOENT', 'EBUSY', 'EPERM'].includes(error.code)) throw error;
        return null;
      }
    }, 'the isolated Chrome test process');
    cdp = await connectDebugger(endpoint);
    const find = url => waitFor(async () =>
      (await cdp.send('Target.getTargets')).targetInfos.find(target => target.type === 'page' && target.url === url), url);
    await find(page.url + '?initial');
    const launched = spawn(launcher, [], {stdio: 'ignore'});
    const [exitCode] = await once(launched, 'exit');
    assert.equal(exitCode, 0, 'Launcher exit code');
    const root = await find(input);
    const {sessionId} = await cdp.send('Target.attachToTarget', {targetId: root.targetId, flatten: true});
    const evaluate = async expression => (await cdp.send('Runtime.evaluate', {
      expression, returnByValue: true, userGesture: true
    }, sessionId)).result.value;
    const windowId = async target => (await cdp.send('Browser.getWindowForTarget', {targetId: target.targetId})).windowId;
    const originalWindow = await windowId(root);
    const links = await waitFor(async () => {
      const data = await evaluate(`[...document.links].map(a => ({url: a.href, target: a.target}))`);
      return data?.length ? data : null;
    }, 'the installed preview page links');
    assert.equal(await evaluate('matchMedia("(display-mode: standalone)").matches'), true);
    const tvb = links.find(link => link.url === jadeUrl);
    const task = links.find(link => link.url === taskUrl);
    assert.ok(task && tvb, 'Expected official task and Jade entry points');
    assert.ok(['', '_self'].includes(task.target) && ['', '_self'].includes(tvb.target), 'Preview links must stay in-app');

    // Exercise the real anchor behaviour without contacting TVB from a VM.
    const syntheticTarget = page.url + '?from-preview';
    await evaluate(`{
      const link = Array.from(document.links).find(a => a.href === ${JSON.stringify(jadeUrl)});
      link.href = ${JSON.stringify(syntheticTarget)};
      link.click();
    }`);
    const opened = await find(syntheticTarget);
    assert.equal(opened.targetId, root.targetId);
    assert.equal(await windowId(opened), originalWindow);
    assert.equal(await evaluate('matchMedia("(display-mode: standalone)").matches'), true);
    console.log(JSON.stringify({chrome: (await cdp.send('Browser.getVersion')).product,
      installedLauncher: true, officialAnchors: true, sameStandaloneWindow: true}));
  } finally {
    if (cdp) {
      try { await cdp.send('Browser.close'); } catch {}
      cdp.close();
    }
    if (chrome.exitCode === null) chrome.kill();
    page.server.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
