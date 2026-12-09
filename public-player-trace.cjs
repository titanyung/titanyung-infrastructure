'use strict';
const { chromium } = require('playwright-core');
const { setTimeout: delay } = require('node:timers/promises');

const provider = /(?:^|\.)mytvsuper\.com$/i;
const ads = new Set(['pagead2.googlesyndication.com', 'securepubads.g.doubleclick.net',
    'pubads.g.doubleclick.net', 'www.googletagservices.com', 'www.googletagmanager.com',
    'googleads.g.doubleclick.net', 'imasdk.googleapis.com']);
const channel = 'https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/';
const keywords = [
    ['trackerGuard', /BLOCKS_TRACKERS|MP02-0005/i],
    ['gpt', /\bgoogletag\b/],
    ['adBlock', /ad[_-]?block|[Dd]etect[Aa]d[Bb]lock/],
    ['limitedTag', /pagead2\.googlesyndication\.com\/tag\/js\/gpt\.js/],
    ['standardTag', /securepubads\.g\.doubleclick\.net\/tag\/js\/gpt\.js/],
    ['legacyTag', /googletagservices\.com\/tag\/js\/gpt\.js/]
];

function parse(value) {
    try { return new URL(value); }
    catch { return null; }
}
function route(value) {
    const url = parse(value);
    if (!url || !provider.test(url.hostname)) return 'other';
    if (/^\/(?:tc|sc|en)\/live\/81(?:\/|$)/i.test(url.pathname)) return 'jade-live';
    if (/^\/(?:tc|sc|en)\/scoopplus(?:\/|$)/i.test(url.pathname)) return 'scoopplus';
    return 'provider-other';
}
function scriptKind(url) {
    if (url.pathname === '/tag/js/gpt.js') return 'gpt-script';
    if (url.pathname === '/js/sdkloader/ima3.js') return 'ima-loader';
    if (url.pathname.startsWith('/gampad/')) return 'ad-service';
    if (/\.m?js$/i.test(url.pathname)) return 'other-js';
    return 'other-resource';
}
function classifications(text) {
    const found = [];
    if (/Content.Security.Policy|violates the following.*directive/i.test(text)) found.push('csp');
    if (/MIME type|strict MIME checking|nosniff/i.test(text)) found.push('mime');
    if (/integrity (?:attribute|metadata|digest)|valid digest|SRI/i.test(text)) found.push('integrity');
    if (/Tracking Prevention blocked|third.party cookie.*blocked/i.test(text)) found.push('storage');
    if (/googletag.*is not defined|googletag.*not a function/i.test(text)) found.push('gpt-execution');
    return found;
}
function contextOf(text, expression) {
    const match = expression.exec(text);
    if (!match) return null;
    const region = text.slice(Math.max(0, match.index - 375), match.index + 430);
    const tokens = region.match(/BLOCKS_TRACKERS|MP02-0005|googletag|apiReady|adblock|isAdBlock|pagead2|securepubads|detect|setTimeout|setInterval|createElement|onload|onerror|document|localStorage|typeof|navigator|userAgent|Promise|false|true|iframe|loadScript|appendChild|try|throw|catch/gi);
    return [...new Set(tokens ?? [])].slice(0, 24);
}

function trackerGuard(source) {
    const guard = /BLOCKS_TRACKERS(?:-googletag)?/i.exec(source);
    if (!guard) return {};
    const nearby = source.slice(Math.max(0, guard.index - 400), guard.index + 250);
    return {
        checksGoogleTagType: /typeof\s*(?:\(\s*)?(?:window\.|globalThis\.|self\.)?googletag\b/i.test(nearby),
        mentionsUndefined: /["'](?:undefined|u)["']|\bvoid 0\b/.test(nearby),
        checksApiReady: /googletag\??\.apiReady/.test(nearby)
    };
}

async function main() {
    const result = { routes: [], assets: [], adRequests: [], consoleCategories: [],
        scannedScripts: 0, scriptScanFailures: 0 };
    const browser = await chromium.launch({ channel: 'chrome', headless: false });
    const context = await browser.newContext();
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    const observed = new Map();
    const scans = new Set();
    const categories = new Set();
    await cdp.send('Network.enable');

    cdp.on('Network.requestWillBeSent', data => {
        const uri = parse(data.request.url);
        if (!uri || !ads.has(uri.hostname) || observed.size >= 35) return;
        observed.set(data.requestId, { host: uri.hostname, pathClass: scriptKind(uri),
            resource: data.type ?? 'unknown', initiator: data.initiator.type,
            documentRoute: route(data.documentURL), topRoute: route(page.url()) });
    });
    cdp.on('Network.responseReceived', data => {
        const item = observed.get(data.requestId);
        if (!item) return;
        item.status = data.response.status;
        item.mime = /^[a-z][a-z0-9.+-]*\/[a-z][a-z0-9.+-]*$/i.test(data.response.mimeType)
            ? data.response.mimeType : 'other';
        item.resource = data.type;
    });
    cdp.on('Network.loadingFinished', data => {
        const item = observed.get(data.requestId);
        if (item) item.finished = true;
    });
    cdp.on('Network.loadingFailed', data => {
        const item = observed.get(data.requestId);
        if (!item) return;
        item.error = /^net::ERR_[A-Z0-9_]+$/.test(data.errorText) ? data.errorText : 'other';
        if (/^[A-Za-z-]+$/.test(data.blockedReason ?? '')) item.blockedReason = data.blockedReason;
    });
    page.on('console', msg => classifications(msg.text()).forEach(x => categories.add(x)));
    page.on('pageerror', err => classifications(err.message).forEach(x => categories.add(x)));
    page.on('framenavigated', frame => {
        if (frame === page.mainFrame() && result.routes.length < 12) result.routes.push(route(frame.url()));
    });
    page.on('response', response => {
        const url = parse(response.url());
        if (!url || !provider.test(url.hostname) || response.request().resourceType() !== 'script' ||
            result.scannedScripts >= 55) return;
        result.scannedScripts++;
        const task = response.body().then(body => {
            if (body.length > 8_000_000) return;
            const source = body.toString('utf8');
            const hits = keywords.filter(([, exp]) => exp.test(source)).map(([name, exp]) => ({
                name, context: contextOf(source, exp), ...(name === 'trackerGuard' ? trackerGuard(source) : {})
            }));
            if (hits.length > 0 && result.assets.length < 24)
                result.assets.push({ host: url.hostname, hits });
        }).catch(() => { result.scriptScanFailures++; });
        scans.add(task);
        void task.finally(() => scans.delete(task));
    });
    try {
        await page.goto(channel, { waitUntil: 'domcontentloaded', timeout: 24000 }).catch(() => null);
        await delay(11500);
        await Promise.race([Promise.allSettled([...scans]), delay(5000)]);
        result.currentRoute = route(page.url());
        result.pageState = await page.evaluate(() => ({
            trackerMessage: /BLOCKS_TRACKERS-googletag/i.test(document.body?.innerText ?? ''),
            gptApiReady: globalThis.googletag?.apiReady === true
        })).catch(() => null);
        result.adRequests = [...observed.values()];
        result.consoleCategories = [...categories];
        return result;
    } finally {
        await browser.close();
    }
}

main().then(result => console.log('PUBLIC_PLAYER_TRACE ' + JSON.stringify(result)))
    .catch(error => { console.log('PUBLIC_PLAYER_TRACE ' + JSON.stringify({ error: error.name })); });
