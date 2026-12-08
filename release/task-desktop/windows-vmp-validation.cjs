'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {app, BrowserWindow, components, session} = require('electron');

const jobDirectory = process.env.TITANYUNG_VMP_CI_DIR;
const profile = process.env.TASK_DRM_PROFILE || path.join(jobDirectory, 'profile');
const reportPath = process.env.TASK_DRM_REPORT || path.join(jobDirectory, 'report.json');

const lab = 'https://castlabs.github.io/wv-vmp-lab/';
const fixture = 'https://www.mytvsuper.com/__titanyung_windows_ci_fixture__';
const report = {build: '3.1.2-r6', runtime: process.versions.electron};
const preferences = {
  contextIsolation: true,
  nodeIntegration: false,
  sandbox: true,
  webSecurity: true,
  backgroundThrottling: false
};

fs.mkdirSync(profile, {recursive: true});
app.setPath('userData', profile);
app.on('window-all-closed', () => {});

function writeResult() {
  fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n');
}

async function withTimeout(operation, milliseconds) {
  const controller = new AbortController();
  try {
    return await Promise.race([
      operation,
      delay(milliseconds, null, {signal: controller.signal}).then(() => {
        throw Object.assign(new Error('Timeout'), {code: 'TIMEOUT'});
      })
    ]);
  } finally {
    controller.abort();
  }
}

function errorKind(error) {
  const value = error.code || error.name;
  return /^[-A-Za-z0-9_]{1,50}$/.test(value) ? value : 'ERROR';
}

function createWindow() {
  const window = new BrowserWindow({width: 1180, height: 800, show: false, webPreferences: preferences});
  window.webContents.setWindowOpenHandler(() => ({action: 'deny'}));
  return window;
}

async function runBaseline(playbackProbe) {
  const protocol = session.defaultSession.protocol;
  let servedFixture = false;
  // This temporary handler serves only a synthetic document at a secure origin.
  // No request or license exchange is made with myTV SUPER.
  protocol.handle('https', request => {
    if (request.url !== fixture) return new Response(null, {status: 404});
    servedFixture = true;
    return new Response('<!doctype html><meta charset="utf-8"><title>Local EME fixture</title>', {
      headers: {'content-type': 'text/html; charset=utf-8'}
    });
  });
  const window = createWindow();
  try {
    const contents = window.webContents;
    await withTimeout(window.loadURL(fixture), 20000);
    if (!servedFixture) throw Object.assign(new Error('Fixture not served'), {code: 'NO_LOCAL_FIXTURE'});
    const details = await withTimeout(contents.executeJavaScript(playbackProbe), 18000);
    return {
      syntheticOrigin: true,
      chromeIdentity: /Chrome\/\d+/.test(details.userAgent) && !/Electron\//.test(details.userAgent),
      secureContext: details.secureContext,
      emeApi: details.emeApi,
      h264: details.h264,
      aac: details.aac,
      widevine: details.widevine
    };
  } finally {
    window.destroy();
    protocol.unhandle('https');
  }
}

function prepareLab(backend) {
  const options = Array.from(document.querySelectorAll('#backendSelect option'));
  const select = document.getElementById('backendSelect');
  const asset = document.getElementById('contentSelect');
  const load = document.getElementById('loadContentBtn');
  const option = options.find(candidate => candidate.textContent.trim() === backend);
  const clip = asset && Array.from(asset.options).find(candidate => candidate.textContent.trim() === 'Tears of Steel / H264');
  if (!option || !select || !clip || !load || typeof window.shaka?.Player !== 'function') return false;
  select.value = option.value;
  asset.value = clip.value;
  load.click();
  return true;
}

function inspectLab() {
  const video = document.getElementById('video');
  const log = document.getElementById('logBox')?.textContent ?? '';
  const status = Array.from(log.matchAll(/<<\s+LICENSE\s*\|\s*(PLATFORM_[A-Z_]+)/g)).at(-1)?.[1] ?? null;
  const error = log.match(/Shaka Error ([A-Z0-9_]+\.[A-Z0-9_]+)/i)?.[1] ?? null;
  const mediaError = video?.error?.code ?? null;
  const playback = Boolean(video && video.currentTime >= 2 &&
    (!video.getVideoPlaybackQuality || video.getVideoPlaybackQuality().totalVideoFrames > 0));
  if (video?.readyState >= 2 && video.paused && !video.error) {
    video.muted = true;
    video.play().catch(() => {});
  }
  return {status, licenseRequested: />>\s+LICENSE_REQUEST\b/.test(log), playback, error, mediaError};
}

async function runLab(backend) {
  const window = createWindow();
  try {
    await withTimeout(window.loadURL(lab), 30000);
    if (window.webContents.getURL() !== lab) return {outcome: 'unexpected-navigation'};
    const contents = window.webContents;
    const attempt = '(' + prepareLab.toString() + ')(' + JSON.stringify(backend) + ')';
    if (!await withTimeout(contents.executeJavaScript(attempt, true), 8000)) {
      return {outcome: 'lab-dom-or-player-unavailable'};
    }
    const probe = '(' + inspectLab.toString() + ')()';
    for (let tick = 0; tick < 45; tick += 1) {
      await delay(1000);
      const evidence = await withTimeout(contents.executeJavaScript(probe, true), 5000);
      if (evidence.playback || evidence.error || evidence.mediaError || tick === 44) {
        const verified = ['PLATFORM_SOFTWARE_VERIFIED', 'PLATFORM_HARDWARE_VERIFIED',
          'PLATFORM_SECURE_STORAGE_SOFTWARE_VERIFIED'].includes(evidence.status);
        const outcome = evidence.playback
          ? (verified ? 'verified-playback' : 'playback-without-verification')
          : (evidence.error || evidence.mediaError ? 'player-error' : 'playback-timeout');
        return {outcome, ...evidence};
      }
    }
  } finally {
    window.destroy();
  }
}

async function collect() {
  const localModule = path.join(__dirname, 'media-compat.cjs');
  const productionModule = fs.existsSync(localModule)
    ? localModule
    : path.join(process.resourcesPath, 'app-r6.asar', 'media-compat.cjs');
  const {configureMediaSession, playbackProbe} = require(productionModule);
  const media = configureMediaSession(app, session.defaultSession);
  const id = components?.WIDEVINE_CDM_ID;
  let stage = 'component';
  try {
    if (!id) throw Object.assign(new Error('Component API missing'), {code: 'NO_COMPONENT_API'});
    await withTimeout(components.whenReady([id]), 75000);
    const component = components.status()[id];
    report.component = {version: component?.version, status: component?.status};
    if (!component?.version) throw Object.assign(new Error('Component absent'), {code: 'NO_CDM_VERSION'});
    stage = 'synthetic-baseline';
    try {
      report.baseline = await runBaseline(playbackProbe);
    } catch (error) {
      report.baseline = {error: errorKind(error)};
    }
    const syntheticAllowed = media.decisions.some(decision =>
      decision.phase === 'check' &&
      decision.requestingOrigin === 'https://www.mytvsuper.com' && decision.allowed);
    report.productionPermissionChecks = {syntheticTvbAllowed: syntheticAllowed};
    for (const backend of ['Production', 'UAT']) {
      stage = backend;
      try {
        report[backend] = await runLab(backend);
      } catch (error) {
        report[backend] = {outcome: 'harness-error', error: errorKind(error)};
      }
      if (report.Production?.outcome === 'verified-playback') break;
    }
  } catch (error) {
    report.failure = {stage, error: errorKind(error)};
  }
  const protectedChecks = media.decisions.filter(decision => decision.phase === 'check');
  if (report.productionPermissionChecks) {
    report.productionPermissionChecks.labAllowed =
      protectedChecks.some(decision => decision.requestingOrigin === 'https://castlabs.github.io' && decision.allowed);
  }
}

app.whenReady().then(collect).catch(error => {
  report.failure = {stage: 'initialization', error: errorKind(error)};
}).finally(() => {
  writeResult();
  app.exit(0);
});
