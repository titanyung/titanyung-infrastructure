'use strict';

function isMytvAddress(address) {
  try {
    const url = new URL(address);
    const host = url.hostname.replace(/\.$/, '');
    return url.protocol === 'https:' && !url.port && !url.username && !url.password &&
      (host === 'mytvsuper.com' || host.endsWith('.mytvsuper.com'));
  } catch { return false; }
}

function chromeUserAgent(userAgent) {
  if (!/\bChrome\/\d+\./.test(userAgent)) throw new Error('Chromium user agent is unavailable');
  return userAgent.replace(/\s(?:Electron|titanyung-task|titanyung-task-release)\/[^\s]+/gi, '').trim();
}

function allowPermission(permission, requestingUrl, embeddingUrl) {
  if (permission === 'clipboard-sanitized-write') return true;
  return permission === 'mediaKeySystem' && isMytvAddress(requestingUrl) && isMytvAddress(embeddingUrl);
}

function origin(address) {
  try { return new URL(address).origin; } catch { return null; }
}

function configureMediaSession(app, mediaSession) {
  const userAgent = chromeUserAgent(mediaSession.getUserAgent());
  // Chromium opens target=_blank links with the application fallback on the
  // first navigation, even when the session has its own user agent override.
  app.userAgentFallback = userAgent;
  mediaSession.setUserAgent(userAgent);
  const decisions = [];
  const check = (phase, permission, requestingUrl, embeddingUrl) => {
    const allowed = allowPermission(permission, requestingUrl, embeddingUrl);
    if (permission === 'mediaKeySystem') {
      decisions.push({phase, requestingOrigin: origin(requestingUrl), embeddingOrigin: origin(embeddingUrl), allowed});
      if (decisions.length > 12) decisions.shift();
    }
    return allowed;
  };
  mediaSession.setPermissionRequestHandler((contents, permission, respond, details = {}) => {
    const embeddingUrl = contents?.getURL?.();
    respond(check('request', permission, details.requestingUrl ?? embeddingUrl, embeddingUrl));
  });
  mediaSession.setPermissionCheckHandler((contents, permission, requestingOrigin, details = {}) =>
    check('check', permission, requestingOrigin, contents?.getURL?.() ?? details.embeddingOrigin)
  );
  return {userAgent, decisions};
}

const playbackProbe = `(async () => {
  const report = {
    origin: location.origin,
    userAgent: navigator.userAgent,
    secureContext: window.isSecureContext,
    emeApi: typeof navigator.requestMediaKeySystemAccess === 'function',
    h264: MediaSource.isTypeSupported('video/mp4; codecs="avc1.42E01E"'),
    aac: MediaSource.isTypeSupported('audio/mp4; codecs="mp4a.40.2"'),
    widevine: []
  };
  if (!report.emeApi) return report;
  for (const [name, codec, robustness] of [
    ['H264', 'video/mp4; codecs="avc1.42E01E"', undefined],
    ['H264 software', 'video/mp4; codecs="avc1.42E01E"', 'SW_SECURE_CRYPTO'],
    ['VP9 software', 'video/webm; codecs="vp9"', 'SW_SECURE_CRYPTO']
  ]) {
    let stage = 'requestKeySystem';
    try {
      const test = (async () => {
        const access = await navigator.requestMediaKeySystemAccess('com.widevine.alpha', [{
          initDataTypes: ['cenc'],
          videoCapabilities: [{contentType: codec, ...(robustness ? {robustness} : {})}],
          distinctiveIdentifier: 'optional', persistentState: 'optional', sessionTypes: ['temporary']
        }]);
        stage = 'createMediaKeys';
        await access.createMediaKeys();
        return {name, supported: true, mediaKeysCreated: true};
      })();
      let timer;
      try {
        report.widevine.push(await Promise.race([test, new Promise((_, reject) => {
          timer = setTimeout(() => reject(new DOMException('Timed out', 'TimeoutError')), 4000);
        })]));
      } finally { clearTimeout(timer); }
    } catch (error) { report.widevine.push({name, supported: false, stage, error: error.name}); }
  }
  return report;
})()`;

module.exports = {isMytvAddress, chromeUserAgent, allowPermission, configureMediaSession, playbackProbe};
