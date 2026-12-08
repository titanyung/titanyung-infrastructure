'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const sourceFile = path.resolve(process.argv[2] || path.join(__dirname, 'app/main.cjs'));
const source = fs.readFileSync(sourceFile, 'utf8');
const settle = () => new Promise(setImmediate);
const video = 'https://www.mytvsuper.com/tc/live/81/';

function boot() {
  const listeners = {};
  const operations = {requested: [], windows: [], errors: [], navigation: []};
  let available = false;
  let release;
  let reject;
  const components = {
    WIDEVINE_CDM_ID: 'official-widevine-id',
    whenReady(ids) {
      operations.requested.push(Array.from(ids));
      return new Promise((yes, no) => {
        release = () => { available = true; yes([]); };
        reject = () => no(new Error('CDM failed'));
      });
    },
    status() { return {'official-widevine-id': {version: available ? '4.10' : null}}; }
  };
  class BrowserWindow {
    static fromWebContents(contents) { return contents.owner; }
    constructor(opts) { this.opts = opts; operations.windows.push(this); }
    loadURL(url) { this.url = url; return Promise.resolve(); }
  }
  const app = {on(name, fn) { listeners[name] = fn; }, whenReady() { return new Promise(() => {}); }};
  const electron = {
    app, BrowserWindow, components, ipcMain: {handle() {}}, Menu: {}, session: {},
    dialog: {showErrorBox(...args) { operations.errors.push(args); }}
  };
  const context = {URL, process:{platform:'win32'}, __dirname:path.dirname(sourceFile), require:name => name==='electron' ? electron : name.startsWith('./') ? require(path.resolve(path.dirname(sourceFile), name)) : require(name)};
  vm.runInNewContext(source, context);
  const events = {};
  const contents = {
    id:1, owner:{name:'manager'}, isDestroyed() { return false; },
    setWindowOpenHandler(fn) { this.popup = fn; },
    on(type, fn) { events[type] = fn; },
    loadURL(url) { operations.navigation.push(url); return Promise.resolve(); }
  };
  listeners['web-contents-created']({},contents);
  function navigate(type,args,url,isMainFrame) {
    const event={blocked:false,url,isMainFrame,preventDefault(){this.blocked=true;}};
    events[type](event,...args);
    return event.blocked;
  }
  return {operations,contents,navigate,release:()=>release(),reject:()=>reject()};
}

(async () => {
  const popupCase=boot();
  assert.equal(popupCase.contents.popup({url:video}).action,'deny');
  assert.deepEqual(popupCase.operations.requested,[['official-widevine-id']]);
  assert.equal(popupCase.operations.windows.length,0);
  for (const url of ['https://task.titanyung.top/', 'https://mytvsuper.com.other.example/', 'https://badmytvsuper.com/', 'about:blank']) {
    const p=popupCase.contents.popup({url});
    assert.equal(p.action,'allow');
    assert.equal(p.overrideBrowserWindowOptions.webPreferences.sandbox,true);
    assert.equal(p.overrideBrowserWindowOptions.webPreferences.nodeIntegration,false);
  }
  assert.equal(popupCase.contents.popup({url:'https://mytvsuper.com@other.example/'}).action,'deny');
  popupCase.release();
  await settle();
  assert.equal(popupCase.operations.windows[0].url,video);
  assert.equal(popupCase.operations.windows[0].opts.parent,popupCase.contents.owner);
  assert.equal(popupCase.contents.popup({url:video}).action,'allow');

  const navigationCase=boot();
  assert.equal(navigationCase.navigate('will-redirect',[{url:video,isMainFrame:false}]),false);
  assert.equal(navigationCase.navigate('will-frame-navigate',[],video,false),false);
  assert.equal(navigationCase.navigate('will-navigate',[],video,true),true);
  assert.deepEqual(navigationCase.operations.navigation,[]);
  navigationCase.release();
  await settle();
  assert.deepEqual(navigationCase.operations.navigation,[video]);
  assert.equal(navigationCase.navigate('will-navigate',[],video,true),false);

  const retryCase=boot();
  assert.equal(retryCase.navigate('will-redirect',[video,false,true]),true);
  retryCase.reject();
  await settle();
  assert.equal(retryCase.operations.errors.length,1);
  assert.deepEqual(retryCase.operations.navigation,[]);
  assert.equal(retryCase.contents.popup({url:video}).action,'deny');
  retryCase.release();
  await settle();
  assert.equal(retryCase.operations.windows[0].url,video);
  assert.equal(retryCase.operations.requested.length,2);
  console.log('Embedded window, official component readiness, retries, and main-frame checks passed.');
})().catch(error=>{console.error(error); process.exitCode=1;});
