const { setTimeout: delay } = require('node:timers/promises');

const port = Number(process.argv[2]);
if (!Number.isInteger(port) || port < 1024 || port > 65535) process.exit(2);

const workbench = 'https://task.titanyung.top';
const dashboard = 'https://nav.titanyung.top';
const jadePath = '/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/';
const canonicalJade = `https://mytvsuper.com${jadePath}`;

function address(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.port && !url.username && !url.password ? url : null;
  } catch { return null; }
}

function publicProvider(value) {
  const url = address(value);
  if (!url || !['www.mytvsuper.com', 'mytvsuper.com'].includes(url.hostname)) return null;
  const path = url.pathname.replace(/%[0-9a-f]{2}/gi, part => part.toUpperCase());
  const safePaths = ['/', '/tc/home', '/tc/home/', '/tc/live', '/tc/live/', '/tc/live/81', '/tc/live/81/', jadePath.slice(0, -1), jadePath];
  return { origin: url.origin, path: safePaths.includes(path) ? path : 'other' };
}

async function poll(getResult, milliseconds) {
  const deadline = Date.now() + milliseconds;
  do {
    try {
      const result = await getResult();
      if (result) return result;
    } catch {}
    await delay(400);
  } while (Date.now() < deadline);
  return null;
}

async function localCdp(path) {
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    signal: AbortSignal.timeout(1300), redirect: 'error'
  });
  if (!response.ok) throw new Error('cdp-http-unavailable');
  return response.json();
}

async function targets() {
  return (await localCdp('/json/list')).filter(target => target.type === 'page');
}

async function connect(target) {
  const endpoint = new URL(target.webSocketDebuggerUrl);
  if (endpoint.protocol !== 'ws:' || !['127.0.0.1', 'localhost'].includes(endpoint.hostname) ||
      Number(endpoint.port) !== port || endpoint.username || endpoint.password || endpoint.search || endpoint.hash ||
      !/^\/devtools\/page\/[a-z0-9-]+$/i.test(endpoint.pathname)) {
    throw new Error('unexpected-cdp-endpoint');
  }
  endpoint.hostname = '127.0.0.1';
  const socket = new WebSocket(endpoint);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error('cdp-connection-timeout'));
    }, 3000);
    socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
    socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('cdp-connection-failed')); }, { once: true });
  });
  let sequence = 0;
  const commands = new Map();
  const listeners = new Map();
  socket.addEventListener('message', event => {
    const reply = JSON.parse(event.data);
    listeners.get(reply.method)?.(reply.params);
    const command = commands.get(reply.id);
    if (!command) return;
    clearTimeout(command.timer);
    commands.delete(reply.id);
    if (reply.error) command.reject(new Error('cdp-command-rejected'));
    else command.resolve(reply.result);
  });
  return {
    close: () => socket.close(),
    on: (method, handler) => listeners.set(method, handler),
    send(method, params = {}) {
      const id = ++sequence;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          commands.delete(id);
          reject(new Error('cdp-command-timeout'));
        }, 4000);
        commands.set(id, { timer, resolve, reject });
        socket.send(JSON.stringify({ id, method, params }));
      });
    }
  };
}

async function evaluate(cdp, expression, userGesture = false) {
  const result = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, userGesture });
  if (result.exceptionDetails) throw new Error('page-evaluation-failed');
  return result.result.value;
}

function activateLink(source, kind) {
  if (location.origin !== source) return null;
  const links = [...document.querySelectorAll('a[href]')];
  for (const link of links) {
    let url;
    try { url = new URL(link.href); } catch { continue; }
    if (url.protocol !== 'https:' || url.port || url.username || url.password || !link.getClientRects().length) continue;
    if (kind === 'dashboard') {
      if (url.origin !== 'https://nav.titanyung.top' || url.pathname !== '/') continue;
      link.click();
      return { pressed: true };
    }
    if (!['www.mytvsuper.com', 'mytvsuper.com'].includes(url.hostname)) continue;
    const knownPaths = ['/', '/tc/home', '/tc/home/', '/tc/live', '/tc/live/', '/tc/live/81', '/tc/live/81/',
      '/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0', '/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/'];
    const path = url.pathname.replace(/%[0-9a-f]{2}/gi, part => part.toUpperCase());
    const card = { origin: url.origin, path: knownPaths.includes(path) ? path : 'other', targetBlank: link.target === '_blank' };
    if (kind === 'television') link.click();
    return card;
  }
  return null;
}

function inspectProvider() {
  if (location.protocol !== 'https:' || !['www.mytvsuper.com', 'mytvsuper.com'].includes(location.hostname)) return null;
  const text = document.body?.innerText ?? '';
  const videos = [...document.querySelectorAll('video')];
  return {
    ready: document.readyState === 'complete',
    videoElements: videos.length,
    playing: videos.some(video => !video.paused && video.currentTime > 2 && video.readyState >= 2),
    drmUnsupported: /\bDRM_NOT_SUPPORTED\b/.test(text),
    regionMessage: /地區限制|地区限制|僅限香港|仅限香港|香港地區|香港地区|not available in your (?:location|region)/i.test(text),
    genericError: /未能播放|無法播放|无法播放|播放失敗|播放失败|發生錯誤|发生错误|有些問題|有些问题|something went wrong|unable to play/i.test(text)
  };
}

function remember(list, route) {
  if (route && list.length < 12 && JSON.stringify(list.at(-1)) !== JSON.stringify(route)) list.push(route);
}

async function observeProvider(before, entry) {
  const observedRoutes = [];
  let observation = null;
  let page = null;
  let previousId;
  const deadline = Date.now() + 17000;
  try {
    do {
      try {
        const target = (await targets()).find(row => (!before.has(row.id) || row.id === entry.id) && publicProvider(row.url));
        if (target) {
          remember(observedRoutes, publicProvider(target.url));
          if (target.id !== previousId) {
            page?.close();
            page = await connect(target);
            previousId = target.id;
            page.on('Page.frameNavigated', event => {
              if (!event.frame.parentId) remember(observedRoutes, publicProvider(event.frame.url));
            });
            await page.send('Page.enable');
          }
          const status = await evaluate(page, `(${inspectProvider.toString()})()`);
          observation = { separateWindow: target.id !== entry.id, ...status };
          if (status?.playing || status?.drmUnsupported) break;
        }
      } catch {}
      await delay(650);
    } while (Date.now() < deadline);
    return { observedRoutes, finalRoute: observedRoutes.at(-1) ?? null, ...observation };
  } finally { page?.close(); }
}

async function run() {
  const report = {};
  const version = await poll(() => localCdp('/json/version'), 24000);
  if (!version) return { stage: 'local-cdp-unavailable' };
  report.runtimeVersion = String(version.Browser).match(/\d+\.\d+\.\d+\.\d+/)?.[0] ?? null;
  const root = await poll(async () => (await targets()).find(target => address(target.url)?.origin === workbench), 12000);
  if (!root) return { ...report, stage: 'workbench-target-unavailable' };
  const main = await connect(root);
  let board;
  try {
    report.workbenchCard = await poll(() => evaluate(main, `(${activateLink.toString()})(${JSON.stringify(workbench)}, 'inspect-television')`), 2500);
    const dashboardPressed = await poll(() => evaluate(main, `(${activateLink.toString()})(${JSON.stringify(workbench)}, 'dashboard')`, true), 5500);
    const boardTarget = dashboardPressed && await poll(async () => (await targets()).find(target => address(target.url)?.origin === dashboard), 9000);
    if (boardTarget) {
      board = await connect(boardTarget);
      const before = new Set((await targets()).map(target => target.id));
      const card = await poll(() => evaluate(board, `(${activateLink.toString()})(${JSON.stringify(dashboard)}, 'television')`, true), 6500);
      report.dashboard = card ? { card, ...(await observeProvider(before, boardTarget)) } : { stage: 'public-card-unavailable' };
    } else report.dashboard = { stage: dashboardPressed ? 'dashboard-target-unavailable' : 'workbench-dashboard-link-unavailable' };

    const beforeDirect = new Set((await targets()).map(target => target.id));
    const opener = boardTarget && address((await targets()).find(target => target.id === boardTarget.id)?.url)?.origin === dashboard
      ? { cdp: board, target: boardTarget, origin: dashboard }
      : { cdp: main, target: root, origin: workbench };
    try {
      const opened = await evaluate(opener.cdp, `location.origin === ${JSON.stringify(opener.origin)} && (window.open(${JSON.stringify(canonicalJade)}, '_blank', 'noopener'), true)`, true);
      report.direct = opened ? await observeProvider(beforeDirect, opener.target) : { stage: 'canonical-popup-unavailable' };
    } catch { report.direct = { stage: 'canonical-popup-unavailable' }; }
    return { stage: 'complete', ...report };
  } finally { board?.close(); main.close(); }
}

run().then(report => console.log('TVB_ROUTE_RESULT ' + JSON.stringify(report))).catch(() => {
  console.log('TVB_ROUTE_RESULT {"stage":"harness-error"}');
}).finally(() => process.exit(0));
