const { chromium } = require('playwright-core');
const { setTimeout: delay } = require('node:timers/promises');

const jade = 'https://mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/';

function providerRoute(address) {
  let url;
  try { url = new URL(address); } catch { return null; }
  if (url.protocol !== 'https:' || url.port || url.username || url.password ||
      !['www.mytvsuper.com', 'mytvsuper.com'].includes(url.hostname)) return null;

  const parts = url.pathname.split('/').filter(Boolean);
  const language = ['en', 'sc', 'tc'].includes(parts[0]?.toLowerCase()) ? parts.shift().toLowerCase() : null;
  const prefix = language ? `${url.origin}/${language}` : url.origin;
  const [rawSegment, token, slug] = parts;
  const segment = rawSegment?.toLowerCase();
  if (['geo', 'geoblock', 'geo-block', 'geo-restriction', 'region', 'region-blocked', 'out-of-region',
    'not-in-region', 'not-available', 'outside-hong-kong', 'area-restriction', 'overseas'].includes(segment)) {
    return `${prefix}/[geo-or-region]`;
  }
  if (!segment) return `${prefix}/`;
  if (segment === 'home') return `${prefix}/home`;
  if (segment === 'live') {
    if (!token) return `${prefix}/live`;
    if (token !== '81') return `${prefix}/live/[other-channel]`;
    if (!slug) return `${prefix}/live/81`;
    return slug.toUpperCase() === '%E7%BF%A1%E7%BF%A0%E5%8F%B0'
      ? `${prefix}/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/`
      : `${prefix}/live/81/[other-slug]`;
  }
  if (['movie', 'movies', 'vod', 'program', 'programme', 'video'].includes(segment)) return `${prefix}/[other-media]`;
  if (['error', '404', 'maintenance', 'unavailable', 'service-unavailable'].includes(segment)) return `${prefix}/[error-page]`;
  if (['login', 'signin', 'register', 'account'].includes(segment)) return `${prefix}/[account-page]`;
  return `${prefix}/${language && /^[a-z-]{1,30}$/.test(rawSegment) ? rawSegment : '[other-non-media]'}`;
}

function inspect() {
  if (location.protocol !== 'https:' || !['www.mytvsuper.com', 'mytvsuper.com'].includes(location.hostname)) return null;
  const text = document.body?.innerText ?? '';
  const videos = [...document.querySelectorAll('video')];
  return {
    ready: document.readyState === 'complete',
    videoElements: videos.length,
    playing: videos.some(video => !video.paused && video.currentTime > 2 && video.readyState >= 2),
    drmUnsupported: /\bDRM_NOT_SUPPORTED\b/.test(text),
    regionMessage: /地區限制|地区限制|僅限香港|仅限香港|not available in (?:your|this) (?:location|region|country)|only available in Hong Kong/i.test(text),
    browserUnsupported: /(?:瀏覽器|浏览器)[^。\r\n]{0,25}(?:不支援|不支持)|unsupported browser|browser[^.\r\n]{0,45}(?:not supported|does not support)/i.test(text),
    loginRequired: /請先登入|请先登录|登入後(?:觀看|收看)|登录后(?:观看|收看)|(?:sign in|log in) to (?:watch|continue)/i.test(text),
    subscriptionRequired: /需要訂閱|需要订阅|訂閱後觀看|订阅后观看|subscription required|subscribe to watch/i.test(text),
    maintenanceMessage: /服務維護中|服务维护中|system is under maintenance|service is under maintenance/i.test(text),
    genericError: /未能播放|無法播放|无法播放|發生錯誤|发生错误|something went wrong|unable to play|page is not available at the moment/i.test(text)
  };
}

function safeError(error) {
  return String(error?.message ?? '').match(/\bnet::(ERR_[A-Z_]+)\b/)?.[1] ??
    (/^[a-zA-Z]{1,40}$/.test(error?.name ?? '') ? error.name : 'browser-error');
}

async function run() {
  const browser = await chromium.launch({ channel: 'chrome', headless: false, chromiumSandbox: true, timeout: 10000 });
  const version = browser.version().match(/\d+\.\d+\.\d+\.\d+/)?.[0] ?? null;
  const navigation = [];
  let navigationError;
  let evidence;
  let route;
  function record(kind, address, more = {}) {
    const observed = providerRoute(address);
    if (observed && navigation.length < 60) navigation.push({ kind, route: observed, ...more });
  }
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    const root = page.mainFrame();
    page.on('request', request => {
      if (request.isNavigationRequest() && request.frame() === root) {
        record('starting', request.url(), { redirected: Boolean(request.redirectedFrom()) });
      }
    });
    page.on('framenavigated', frame => {
      if (frame === root) record('source', frame.url());
    });
    page.on('response', response => {
      const request = response.request();
      if (request.isNavigationRequest() && request.frame() === root) {
        record('response', response.url(), { httpStatus: response.status() });
      }
    });
    const deadline = Date.now() + 21000;
    try {
      await page.goto(jade, { waitUntil: 'domcontentloaded', timeout: 10000 });
    } catch (error) { navigationError = safeError(error); }
    do {
      try {
        const current = providerRoute(page.url());
        const result = current && await page.evaluate(inspect);
        if (result) {
          route = current;
          evidence = result;
          if (result.playing || result.drmUnsupported) break;
        }
      } catch {}
      await delay(450);
    } while (Date.now() < deadline);
    return { stage: 'complete', version, direct: { route: route ?? null, evidence: evidence ?? null }, navigationError, navigation };
  } finally { await browser.close(); }
}

run().then(report => console.log('TVB_CHROME_RESULT ' + JSON.stringify(report))).catch(error => {
  console.log('TVB_CHROME_RESULT ' + JSON.stringify({ stage: 'harness-error', error: safeError(error) }));
});
