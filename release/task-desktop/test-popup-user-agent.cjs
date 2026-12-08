'use strict';

const assert = require('node:assert/strict');
const {once} = require('node:events');
const http = require('node:http');
const {app, BrowserWindow, session} = require('electron');
const {chromeUserAgent, configureMediaSession} = require('./app/media-compat.cjs');

app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-component-update');

const firstRequestUserAgents = new Map();
const server = http.createServer((request, response) => {
  if (!firstRequestUserAgents.has(request.url)) {
    firstRequestUserAgents.set(request.url, request.headers['user-agent']);
  }
  response.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (request.url === '/') {
    response.end('<a href="/popup" target="_blank" rel="noopener">Open popup</a>');
  } else if (request.url === '/popup') {
    response.end('<script>window.initialUserAgent = navigator.userAgent;</script>');
  } else {
    response.writeHead(404).end();
  }
});

const timeout = setTimeout(() => {
  console.error('Timed out waiting for the first popup navigation.');
  finish(1);
}, 15000);

function finish(exitCode) {
  clearTimeout(timeout);
  server.close();
  app.exit(exitCode);
}

async function checkPopup() {
  await once(server.listen(0, '127.0.0.1'), 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  const popupUrl = `${origin}/popup`;
  const originalUserAgent = session.defaultSession.getUserAgent();
  assert.match(originalUserAgent, /\bElectron\//i);
  const expectedUserAgent = chromeUserAgent(originalUserAgent);
  configureMediaSession(app, session.defaultSession);

  const options = {
    show: false,
    webPreferences: {contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true}
  };
  const parent = new BrowserWindow(options);
  parent.webContents.setWindowOpenHandler(() => ({action: 'allow', overrideBrowserWindowOptions: options}));
  await parent.loadURL(origin);

  const popupCreated = once(parent.webContents, 'did-create-window');
  await parent.webContents.executeJavaScript('document.querySelector("a").click()', true);
  const [popup] = await popupCreated;
  const contents = popup.webContents;
  if (contents.getURL() !== popupUrl || contents.isLoadingMainFrame()) {
    await once(contents, 'did-finish-load');
  }
  assert.equal(contents.getURL(), popupUrl);
  assert.equal(firstRequestUserAgents.get('/popup'), expectedUserAgent, 'First popup HTTP User-Agent');
  const page = await contents.executeJavaScript('({userAgent: window.initialUserAgent, noopener: window.opener === null})');
  assert.equal(page.noopener, true);
  assert.equal(page.userAgent, expectedUserAgent, 'Popup navigator.userAgent at initial page execution');
}

app.whenReady().then(checkPopup).then(() => {
  console.log('First noopener popup navigation sent and exposed the Chromium user agent.');
  finish(0);
}).catch(error => {
  console.error(error);
  finish(1);
});
