'use strict';

const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {app, BrowserWindow, Menu, ipcMain, session, dialog, components, clipboard} = require('electron');
const {isMytvAddress, configureMediaSession, playbackProbe} = require('./media-compat.cjs');

const home = 'https://task.titanyung.top/';
const authFile = path.join(__dirname, 'auth.html');
const authUrl = pathToFileURL(authFile).href;
const prompts = new Map();
const webPreferences = {contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true};
const popupOptions = {width: 1180, height: 800, backgroundColor: '#071320', webPreferences};
let widevineReady = false;
let widevinePreparation;
let mediaSession;

function webPage(address) {
  if (address === 'about:blank') return true;
  try {
    const url = new URL(address);
    return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password;
  } catch {
    return false;
  }
}

function needsWidevine(address) {
  if (process.platform !== 'win32' || widevineReady) return false;
  return isMytvAddress(address);
}

async function showPlaybackDiagnostics(window) {
  const target = [window, ...BrowserWindow.getAllWindows()].find(candidate =>
    candidate && !candidate.isDestroyed() && isMytvAddress(candidate.webContents.getURL())
  );
  if (!target) {
    dialog.showErrorBox('播放诊断', '请先在程序里打开 myTV SUPER 页面，再选择播放诊断。');
    return;
  }
  try {
    const id = components?.WIDEVINE_CDM_ID;
    const status = id ? components.status()[id] : undefined;
    const renderer = await target.webContents.executeJavaScript(playbackProbe);
    const report = {
      build: '3.1.2-r6',
      component: status ? {status: status.status, version: status.version, installedVersion: status.installedVersion} : null,
      ...renderer,
      drmPermissions: mediaSession?.decisions.slice() ?? []
    };
    const text = JSON.stringify(report, null, 2);
    const success = renderer.widevine?.some(result => result.mediaKeysCreated);
    const answer = await dialog.showMessageBox(target, {
      type: success ? 'info' : 'warning', title: '播放诊断',
      message: success ? 'Widevine 播放能力检查通过' : 'Widevine 播放能力检查未通过',
      detail: text, buttons: ['复制诊断', '关闭'], defaultId: 0, cancelId: 1
    });
    if (answer.response === 0) clipboard.writeText(text);
  } catch (error) {
    dialog.showErrorBox('播放诊断失败', error.name + '：请重新打开 myTV SUPER 页面后重试。');
  }
}

function prepareWidevine() {
  if (!widevinePreparation) {
    widevinePreparation = (async () => {
      const id = components?.WIDEVINE_CDM_ID;
      if (!id) throw new Error('Widevine is unavailable in this runtime');
      await components.whenReady([id]);
      if (!components.status()[id]?.version) throw new Error('Widevine was not installed');
      widevineReady = true;
    })().catch(error => {
      widevinePreparation = undefined;
      throw error;
    });
  }
  return widevinePreparation;
}

function openAfterWidevine(contents, callback) {
  prepareWidevine().then(() => {
    if (!contents.isDestroyed()) return callback();
  }).catch(error => {
    if (!contents.isDestroyed() && error.code !== 'ERR_ABORTED') {
      dialog.showErrorBox('无法打开 myTV SUPER', '请检查网络连接，完全退出程序后重新打开，再进入直播。');
    }
  });
}

app.on('web-contents-created', (_, contents) => {
  contents.setWindowOpenHandler(({url}) => {
    if (prompts.has(contents.id) || !webPage(url)) return {action: 'deny'};
    if (needsWidevine(url)) {
      openAfterWidevine(contents, () => {
        const parent = BrowserWindow.fromWebContents(contents) || undefined;
        const window = new BrowserWindow({...popupOptions, parent});
        return window.loadURL(url);
      });
      return {action: 'deny'};
    }
    return {action: 'allow', overrideBrowserWindowOptions: popupOptions};
  });
  const navigationTarget = (event, url) => typeof url === 'string' ? url : url?.url ?? event.url;
  const handleNavigation = (event, url, _isInPlace, isMainFrame) => {
    const target = navigationTarget(event, url);
    if (!webPage(target)) {
      event.preventDefault();
      return;
    }
    const mainFrame = isMainFrame ?? url?.isMainFrame ?? event.isMainFrame ?? true;
    if (mainFrame && !prompts.has(contents.id) && needsWidevine(target)) {
      event.preventDefault();
      openAfterWidevine(contents, () => contents.loadURL(target));
    }
  };
  contents.on('will-navigate', handleNavigation);
  contents.on('will-redirect', handleNavigation);
  contents.on('will-frame-navigate', (event, url) => {
    if (!webPage(navigationTarget(event, url))) event.preventDefault();
  });
  contents.on('will-attach-webview', event => event.preventDefault());
});

function finishPrompt(id, credentials) {
  const entry = prompts.get(id);
  if (!entry) return;
  prompts.delete(id);
  if (credentials) entry.callback(credentials.username, credentials.password);
  else entry.callback();
  if (!entry.window.isDestroyed()) entry.window.close();
}

ipcMain.handle('task-auth-info', event => {
  const entry = prompts.get(event.sender.id);
  if (!entry || event.senderFrame.url !== authUrl) return null;
  return {host: entry.host, realm: entry.realm};
});
ipcMain.handle('task-auth-answer', (event, credentials) => {
  if (!prompts.has(event.sender.id) || event.senderFrame.url !== authUrl) return;
  if (credentials !== null && (typeof credentials?.username !== 'string' || typeof credentials?.password !== 'string')) return;
  finishPrompt(event.sender.id, credentials);
});

app.on('login', (event, contents, details, auth, callback) => {
  event.preventDefault();
  if (!auth.isProxy && !details.url.startsWith('https://')) {
    callback();
    return;
  }
  const parent = contents && BrowserWindow.fromWebContents(contents);
  const window = new BrowserWindow({
    parent: parent || undefined, modal: !!parent, width: 420, height: 325,
    title: '登录网页服务', resizable: false, show: false, backgroundColor: '#101f33',
    webPreferences: {...webPreferences, preload: path.join(__dirname, 'auth-preload.cjs')}
  });
  const id = window.webContents.id;
  prompts.set(id, {window, callback, host: auth.host, realm: auth.realm});
  window.setMenu(null);
  window.once('closed', () => finishPrompt(id, null));
  window.once('ready-to-show', () => window.show());
  window.loadFile(authFile).catch(() => finishPrompt(id, null));
});

function goHome(contents) {
  if (!prompts.has(contents.id)) contents.loadURL(home).catch(error => {
    if (error.code !== 'ERR_ABORTED') dialog.showErrorBox('无法打开工作台', '请检查网络连接，然后选择「工作台」重试。');
  });
}

function createWindow() {
  const window = new BrowserWindow({width: 1280, height: 860, minWidth: 420, minHeight: 420,
    title: '任务管理系统', backgroundColor: '#071320', webPreferences});
  goHome(window.webContents);
}

app.whenReady().then(() => {
  mediaSession = configureMediaSession(app, session.defaultSession);
  if (process.platform === 'win32' && components) {
    prepareWidevine().catch(() => {});
  }
  Menu.setApplicationMenu(Menu.buildFromTemplate([{
    label: '导航',
    submenu: [
      {label: '工作台', accelerator: 'Alt+Home', click: (_, window) => {if (window) goHome(window.webContents);}},
      {label: '返回', accelerator: 'Alt+Left', click: (_, window) => {
        const history = window?.webContents.navigationHistory;
        if (history?.canGoBack()) history.goBack();
      }},
      {label: '前进', accelerator: 'Alt+Right', click: (_, window) => {
        const history = window?.webContents.navigationHistory;
        if (history?.canGoForward()) history.goForward();
      }},
      {role: 'reload', label: '刷新'},
      {label: '播放诊断', accelerator: 'Ctrl+Shift+D', click: (_, window) => showPlaybackDiagnostics(window)},
      {role: 'close', label: '关闭窗口'}
    ]
  }, {role: 'editMenu', label: '编辑'}]));
  createWindow();
  app.on('activate', () => {if (!BrowserWindow.getAllWindows().length) createWindow();});
});
app.on('window-all-closed', () => app.quit());
