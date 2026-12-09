'use strict';

const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const http = require('node:http');
const {once} = require('node:events');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');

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
  const page = await startServer('<!doctype html><title>Cross-origin test site</title><h1>Cross-origin test site</h1>');
  const task = await startServer('<!doctype html><title>Task workbench test</title>' +
    '<a id="popup" rel="noopener noreferrer" target="_blank" href="' + page.url + '?popup">New window</a>' +
    '<a id="same" href="' + page.url + '?same">Same window</a>');
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'task-chrome-app-validation-'));
  const chrome = spawn(process.env.TASK_CHROME, [
    '--user-data-dir=' + profile, '--remote-debugging-address=127.0.0.1',
    '--remote-debugging-port=0', '--no-first-run', '--disable-background-networking',
    '--disable-default-apps', '--disable-sync', '--app=' + task.url
  ], {stdio: 'ignore', windowsHide: false});
  let startError;
  chrome.on('error', error => { startError = error; });
  let cdp;

  try {
    const endpoint = await waitFor(async () => {
      if (startError) throw startError;
      try {
        const [port, route] = (await fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).trim().split(/\r?\n/);
        return 'ws://127.0.0.1:' + port + route;
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        return null;
      }
    }, 'Chrome to open a local debugging socket');
    cdp = await connectDebugger(endpoint);
    const find = url => waitFor(async () =>
      (await cdp.send('Target.getTargets')).targetInfos.find(target => target.type === 'page' && target.url === url), url);
    const attach = async target => (await cdp.send('Target.attachToTarget', {targetId: target.targetId, flatten: true})).sessionId;
    const modes = ['standalone', 'minimal-ui', 'browser', 'window-controls-overlay'];
    const expression = '({modes:' + JSON.stringify(modes) + '.filter(mode => matchMedia("(display-mode: " + mode + ")").matches), opener: window.opener !== null})';
    const readMode = async (target, sessionId) => ({
      windowId: (await cdp.send('Browser.getWindowForTarget', {targetId: target.targetId})).windowId,
      ...(await cdp.send('Runtime.evaluate', {expression, returnByValue: true}, sessionId)).result.value
    });
    const root = await find(task.url);
    const rootSession = await attach(root);
    const before = await readMode(root, rootSession);
    await cdp.send('Runtime.evaluate', {expression: 'document.getElementById("popup").click()', userGesture: true}, rootSession);
    const popup = await find(page.url + '?popup');
    const popupResult = await readMode(popup, await attach(popup));
    await cdp.send('Runtime.evaluate', {expression: 'document.getElementById("same").click()', userGesture: true}, rootSession);
    const same = await find(page.url + '?same');
    const sameResult = await readMode(same, same.targetId === root.targetId ? rootSession : await attach(same));
    console.log(JSON.stringify({
      product: (await cdp.send('Browser.getVersion')).product,
      workbench: before,
      offOriginBlank: {...popupResult, sameTarget: popup.targetId === root.targetId, sameWindow: popupResult.windowId === before.windowId},
      offOriginSameTab: {...sameResult, sameTarget: same.targetId === root.targetId, sameWindow: sameResult.windowId === before.windowId}
    }, null, 2));
  } finally {
    if (cdp) {
      try { await cdp.send('Browser.close'); } catch {}
      cdp.close();
    }
    if (chrome.exitCode === null) chrome.kill();
    task.server.close();
    page.server.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
