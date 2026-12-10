'use strict';
const { chromium } = require('playwright-core');
const { createHash } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');

const jadePath = '/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/';
const googleHosts = new Set(['securepubads.g.doubleclick.net', 'pagead2.googlesyndication.com',
    'www.googletagservices.com', 'www.googletagmanager.com']);
const standard = 'securepubads.g.doubleclick.net/tag/js/gpt.js';
const limited = 'pagead2.googlesyndication.com/tag/js/gpt.js';

function safeHttps(value) {
    try {
        const url = new URL(value);
        return url.protocol === 'https:' && !url.port && !url.username && !url.password ? url : null;
    } catch { return null; }
}

function provider(url) {
    return url && /(?:^|\.)mytvsuper\.com$/i.test(url.hostname);
}

function hostClass(url) {
    return url?.hostname === 'www.mytvsuper.com' ? 'www' : url?.hostname === 'mytvsuper.com' ? 'apex' :
        provider(url) ? 'provider-subdomain' : 'external';
}

function route(value) {
    const url = safeHttps(value);
    if (!provider(url)) return { host: 'external', page: 'other' };
    return { host: hostClass(url), page: /^\/(?:tc|sc|en)\/live\/81(?:\/|$)/i.test(url.pathname) ? 'jade' :
        /^\/(?:tc|sc|en)\/scoopplus(?:\/|$)/i.test(url.pathname) ? 'scoopplus' : 'other-provider-page' };
}

function requestClass(url, resourceType) {
    if (!url || !googleHosts.has(url.hostname)) return null;
    if (url.pathname === '/tag/js/gpt.js') {
        if (url.hostname === 'securepubads.g.doubleclick.net') return 'gpt-standard';
        if (url.hostname === 'pagead2.googlesyndication.com') return 'gpt-limited';
        if (url.hostname === 'www.googletagservices.com') return 'gpt-legacy';
    }
    return resourceType === 'Script' || /\.m?js$/i.test(url.pathname) ? 'other-js' : 'other-resource';
}

const typeOf = String.raw`typeof\s*(?:\(\s*)?(?:(?:window|globalThis|self)\s*\.\s*)?googletag(?:\s*\))?`;
const operator = String.raw`(===|!==|==|!=|<=|>=|<|>)`;
const sentinel = String.raw`(?:"(undefined|u)"|'(undefined|u)'|(void\s+0))`;
const forward = new RegExp(`${typeOf}\\s*${operator}\\s*${sentinel}`, 'g');
const reverse = new RegExp(`${sentinel}\\s*${operator}\\s*${typeOf}`, 'g');

function guardChecks(source) {
    return [...source.matchAll(/BLOCKS_TRACKERS(?:-googletag)?/gi)].slice(0, 8).map(marker => {
        const beforeStart = Math.max(0, marker.index - 480);
        const prefix = source.slice(beforeStart, marker.index);
        const comparisons = [...prefix.matchAll(forward)].map(match => ({ match, direction: 'typeof-first', op: match[1],
            sentinel: match[2] ?? match[3] ?? 'void-0' }));
        comparisons.push(...[...prefix.matchAll(reverse)].map(match => ({ match, direction: 'sentinel-first', op: match[4],
            sentinel: match[1] ?? match[2] ?? 'void-0' })));
        const nearest = comparisons.sort((a, b) => b.match.index - a.match.index)[0];
        const gap = nearest ? prefix.slice(nearest.match.index + nearest.match[0].length) : '';
        const leading = nearest ? prefix.slice(Math.max(0, nearest.match.index - 16), nearest.match.index) : '';
        return {
            marker: /-googletag/i.test(marker[0]) ? 'exact-googletag' : 'tracker-prefix',
            typeCheck: nearest ? { operand: 'typeof googletag', direction: nearest.direction,
                operator: nearest.op, sentinel: nearest.sentinel, distanceToMarker: gap.length,
                control: /\bif\s*\(\s*$/.test(leading) ? 'if' : /^\s*\)?\s*\?/.test(gap) ? 'ternary' :
                    /^\s*\)?\s*&&/.test(gap) ? 'and' : /^\s*\)?\s*\|\|/.test(gap) ? 'or' : 'other',
                outcomeNearby: /\bthrow\b/.test(gap) ? 'throw' : /\breturn\b/.test(gap) ? 'return' : 'other' } : null,
            checksApiReadyNearby: /\bgoogletag\s*(?:\?\.)?\.?\s*apiReady\b/.test(prefix.slice(-200))
        };
    });
}

function loaderChecks(source) {
    const positions = [...source.matchAll(/(?:securepubads\.g\.doubleclick\.net|pagead2\.googlesyndication\.com|www\.googletagservices\.com)\/tag\/js\/gpt\.js/gi)];
    return positions.slice(0, 10).map(match => {
        const window = source.slice(Math.max(match.index - 560, 0), match.index + 540);
        const found = match[0].toLowerCase();
        return {
            tag: found === standard ? 'standard' : found === limited ? 'limited' : 'legacy',
            createsScriptNearby: /createElement\s*\(\s*["']script["']\s*\)/i.test(window),
            insertsDomNearby: /\b(?:appendChild|insertBefore|append|prepend)\s*\(/.test(window),
            initializesCommandQueueNearby: /\bgoogletag\b.{0,130}\bcmd\s*:\s*\[\]/.test(window),
            awaitsNearby: /\bawait\b|\.then\s*\(|\bPromise\b/.test(window),
            errorHandlerNearby: /\bonerror\b|\.catch\s*\(/.test(window),
            loadHandlerNearby: /\bonload\b|\baddEventListener\(\s*["']load/.test(window),
            consentNearby: /\b(?:consent|cookieConsent|consentGranted|__tcfapi|__gpp)\b/i.test(window),
            documentReadinessNearby: /document\.readyState|DOMContentLoaded|\bonMounted\s*\(/.test(window),
            compatibilityNearby: /\b(?:userAgent|adBlock|isAdBlock|isWebView)\b/i.test(window)
        };
    });
}

function classifyLog(text, categories) {
    if (/Content.Security.Policy|violates the following.*directive/i.test(text)) categories.add('csp');
    if (/MIME type|strict MIME checking|nosniff/i.test(text)) categories.add('mime');
    if (/integrity (?:attribute|metadata|digest)|valid digest|SRI/i.test(text)) categories.add('integrity');
    if (/Tracking Prevention blocked|third.party cookie.*blocked/i.test(text)) categories.add('storage');
    if (/googletag.*(?:is not defined|not a function)|ReferenceError.*googletag/i.test(text)) categories.add('gpt-execution');
}

async function trace(browser, hostname) {
    const context = await browser.newContext();
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    const issues = new Set();
    const bundles = new Map();
    const scans = new Set();
    const routes = [];
    const googleRequests = [];
    const pendingRequests = new Map();
    let scanCount = 0;
    let scanFailures = 0;
    let started;
    let firstReadyMs;
    let firstGuardMs;
    let jadeHasEnforcedCsp = false;
    let jadeHasReportOnlyCsp = false;
    const ms = () => started === undefined ? null : Math.round(performance.now() - started);

    function bundleFor(url) {
        if (!provider(url)) return null;
        const key = url.origin + url.pathname;
        if (!bundles.has(key)) {
            if (bundles.size >= 70) return null;
            bundles.set(key, { id: `bundle-${bundles.size + 1}`, host: hostClass(url) });
        }
        return bundles.get(key);
    }

    function initiators(initiator) {
        const result = [];
        for (let stack = initiator?.stack; stack && result.length < 6; stack = stack.parent) {
            for (const frame of stack.callFrames ?? []) {
                const url = safeHttps(frame.url);
                const asset = bundleFor(url);
                if (asset) result.push({ source: route(frame.url).page === 'jade' ? 'jade-inline' : asset.id,
                    line: Number.isInteger(frame.lineNumber) && frame.lineNumber >= 0 ? frame.lineNumber + 1 : null,
                    column: Number.isInteger(frame.columnNumber) && frame.columnNumber >= 0 ? frame.columnNumber + 1 : null });
                if (result.length === 6) break;
            }
        }
        return result;
    }

    function recordResponse(item, response) {
        const url = safeHttps(response?.url);
        if (!url || item.host !== url.hostname || item.kind !== requestClass(url, item.resourceType)) return;
        if (Number.isInteger(response.status) && response.status >= 100 && response.status <= 599) item.status = response.status;
        if (/^[a-z][a-z0-9.+_-]{0,29}\/[a-z0-9.+_-]{1,50}$/i.test(response.mimeType ?? '')) item.mime = response.mimeType;
        item.responseMs = ms();
        const headerNames = Object.keys(response.headers ?? {}).map(name => name.toLowerCase());
        item.responseDeclaredCsp = headerNames.includes('content-security-policy');
    }

    await cdp.send('Network.enable');
    cdp.on('Network.requestWillBeSent', event => {
        const previous = pendingRequests.get(event.requestId);
        if (previous && event.redirectResponse) {
            previous.redirected = true;
            recordResponse(previous, event.redirectResponse);
        }
        pendingRequests.delete(event.requestId);
        const url = safeHttps(event.request.url);
        const kind = requestClass(url, event.type);
        if (!kind || (googleRequests.length >= 32 && !kind.startsWith('gpt-')) || googleRequests.length >= 45) return;
        const item = { host: url.hostname, kind, resourceType: ['Script', 'Document', 'Fetch', 'XHR', 'Image'].includes(event.type) ? event.type : 'Other',
            initiator: ['parser', 'script', 'preload'].includes(event.initiator?.type) ? event.initiator.type : 'other',
            fromPage: route(event.documentURL), requestMs: ms() };
        if (kind.startsWith('gpt-')) item.bundles = initiators(event.initiator);
        googleRequests.push(item);
        pendingRequests.set(event.requestId, item);
    });
    cdp.on('Network.responseReceived', event => {
        if (event.type === 'Document' && route(event.response.url).page === 'jade') {
            const keys = Object.keys(event.response.headers ?? {}).map(name => name.toLowerCase());
            jadeHasEnforcedCsp ||= keys.includes('content-security-policy');
            jadeHasReportOnlyCsp ||= keys.includes('content-security-policy-report-only');
        }
        const item = pendingRequests.get(event.requestId);
        if (item) recordResponse(item, event.response);
    });
    cdp.on('Network.loadingFinished', event => {
        const item = pendingRequests.get(event.requestId);
        if (item) item.finishedMs = ms();
        pendingRequests.delete(event.requestId);
    });
    cdp.on('Network.loadingFailed', event => {
        const item = pendingRequests.get(event.requestId);
        if (item) {
            item.failedMs = ms();
            item.error = /^net::ERR_[A-Z0-9_]{1,55}$/.test(event.errorText) ? event.errorText : 'other-network-error';
            if (/^[a-z-]{1,40}$/i.test(event.blockedReason ?? '')) item.blockedReason = event.blockedReason;
        }
        pendingRequests.delete(event.requestId);
    });
    page.on('console', message => classifyLog(message.text(), issues));
    page.on('pageerror', error => classifyLog(error.message, issues));
    page.on('framenavigated', frame => {
        if (frame === page.mainFrame() && routes.length < 18) routes.push({ ...route(frame.url()), ms: ms() });
    });
    page.on('response', response => {
        const url = safeHttps(response.url());
        const type = response.request().resourceType();
        if (!provider(url) || (type !== 'script' && !(type === 'document' && route(response.url()).page === 'jade')) ||
            !response.ok() || scanCount >= 60) return;
        const asset = bundleFor(url);
        if (!asset || asset.scanned) return;
        asset.scanned = true;
        asset.resource = type;
        scanCount++;
        const scan = response.body().then(body => {
            if (body.length > 8_000_000) return;
            const source = body.toString('utf8');
            asset.guard = guardChecks(source);
            asset.loader = loaderChecks(source);
            if (asset.guard.length || asset.loader.length) asset.publicDigest = createHash('sha256').update(body).digest('hex').slice(0, 12);
        }).catch(() => { scanFailures++; });
        scans.add(scan);
        void scan.finally(() => scans.delete(scan));
    });
    try {
        started = performance.now();
        const ready = page.goto(`https://${hostname}${jadePath}`, { waitUntil: 'domcontentloaded', timeout: 18000 }).catch(() => null);
        const until = started + 26000;
        while (performance.now() < until) {
            if (route(page.url()).page === 'jade') {
                try {
                    const state = await page.evaluate(() => ({
                        guard: /BLOCKS_TRACKERS-googletag/i.test(document.body?.innerText ?? ''),
                        gpt: globalThis.googletag?.apiReady === true
                    }));
                    if (state.guard) firstGuardMs ??= ms();
                    if (state.gpt) firstReadyMs ??= ms();
                } catch {}
            }
            await delay(360);
        }
        await ready;
        await Promise.race([Promise.allSettled([...scans]), delay(1600)]);
        const referenced = new Set(googleRequests.flatMap(request => request.bundles?.map(frame => frame.source) ?? []));
        return { input: hostname === 'www.mytvsuper.com' ? 'www' : 'apex', routes, firstGuardMs: firstGuardMs ?? null,
            firstReadyMs: firstReadyMs ?? null, jadeHasEnforcedCsp, jadeHasReportOnlyCsp, scanCount, scanFailures,
            bundles: [...bundles.values()].filter(asset => asset.guard?.length || asset.loader?.length || referenced.has(asset.id)),
            googleRequests, consoleCategories: [...issues].sort() };
    } finally { await context.close(); }
}

async function main() {
    const browser = await chromium.launch({ channel: 'msedge-beta', headless: false, chromiumSandbox: true, timeout: 12000 });
    try {
        const hosts = process.argv.includes('--compare-apex') ? ['www.mytvsuper.com', 'mytvsuper.com'] : ['www.mytvsuper.com'];
        const cases = await Promise.all(hosts.map(async host => {
            try { return await trace(browser, host); }
            catch (error) { return { input: host === 'www.mytvsuper.com' ? 'www' : 'apex', error: error.name }; }
        }));
        console.log('TVB_EDGE160_DESKTOP ' + JSON.stringify({ browserVersion: browser.version(), cases }));
    } finally { await browser.close(); }
}

main().catch(error => { console.log('TVB_EDGE160_DESKTOP ' + JSON.stringify({ error: error.name })); });
