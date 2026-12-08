'use strict';
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {isMytvAddress, chromeUserAgent, allowPermission, configureMediaSession, playbackProbe} = require('./app/media-compat.cjs');
const tvb = 'https://www.mytvsuper.com/tc/live/81/';
const ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) titanyung-task/3.1.2 Chrome/153.0.8000.1 Electron/45.5.0 Safari/537.36';
assert.equal(chromeUserAgent(ua), ua.replace(' titanyung-task/3.1.2', '').replace(' Electron/45.5.0', ''));
assert.equal(isMytvAddress('https://player.mytvsuper.com:443/'), true);
for (const url of ['http://www.mytvsuper.com/', 'https://mytvsuper.com:8443/', 'https://mytvsuper.com.other.example/', 'https://badmytvsuper.com/', 'https://user@mytvsuper.com/', 'file:///mytvsuper.com', null]) {
  assert.equal(isMytvAddress(url), false);
  assert.equal(allowPermission('mediaKeySystem', url, tvb), false);
  assert.equal(allowPermission('mediaKeySystem', tvb, url), false);
}
for (const permission of ['media', 'display-capture', 'clipboard-read', 'notifications', 'geolocation', 'midiSysex']) {
  assert.equal(allowPermission(permission, tvb, tvb), false);
}
let request, check, configuredUA;
const testApp = {};
const configured = configureMediaSession(testApp, {
  getUserAgent: () => ua, setUserAgent: value => configuredUA = value,
  setPermissionRequestHandler: handler => request = handler,
  setPermissionCheckHandler: handler => check = handler
});
assert.equal(configuredUA, chromeUserAgent(ua));
assert.equal(testApp.userAgentFallback, configuredUA);
const contents = {getURL: () => tvb};
assert.equal(check(contents, 'mediaKeySystem', 'https://player.mytvsuper.com', {}), true);
assert.equal(check(contents, 'mediaKeySystem', 'https://other.example', {}), false);
assert.equal(check(null, 'mediaKeySystem', tvb, {}), false);
assert.equal(check(null, 'mediaKeySystem', tvb, {embeddingOrigin: tvb}), true);
let granted;
request(contents, 'mediaKeySystem', value => granted = value, {requestingUrl: 'https://player.mytvsuper.com/?token=private-value'});
assert.equal(granted, true);
request(contents, 'mediaKeySystem', value => granted = value, {requestingUrl: 'https://other.example/'});
assert.equal(granted, false);
request(contents, 'media', value => granted = value, {requestingUrl: tvb});
assert.equal(granted, false);
assert.ok(!JSON.stringify(configured.decisions).includes('private-value'));
for (let i = 0; i < 20; i++) check(contents, 'mediaKeySystem', tvb, {});
assert.equal(configured.decisions.length, 12);

async function probe(allowed) {
  return vm.runInNewContext(playbackProbe, {
    window: {isSecureContext: true}, location: {origin: 'https://www.mytvsuper.com'},
    navigator: {userAgent: configuredUA, requestMediaKeySystemAccess: async system => {
      assert.equal(system, 'com.widevine.alpha');
      if (!allowed) throw new DOMException('Denied', 'NotAllowedError');
      return {createMediaKeys: async () => ({})};
    }},
    MediaSource: {isTypeSupported: () => true}, DOMException, setTimeout, clearTimeout
  });
}
(async () => {
  const ok = await probe(true);
  assert.equal(ok.widevine.length, 3);
  assert.ok(ok.widevine.every(result => result.supported && result.mediaKeysCreated));
  const denied = await probe(false);
  assert.ok(denied.widevine.every(result => !result.supported && result.error === 'NotAllowedError'));
  console.log('Chrome identity, origin-scoped DRM permission checks/requests, privacy and real EME probe reporting passed.');
})().catch(error => {console.error(error); process.exitCode = 1;});
