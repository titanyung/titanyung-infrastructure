'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

(async () => {
  const folder = process.argv[2] || path.join(__dirname, 'app');
  const handlers = {};
  const answers = [];
  const site = {textContent: ''};
  const form = {
    elements: {username: {value: 'fixture-user'}, password: {value: 'fixture-password'}},
    addEventListener(name, handler) { handlers[name] = handler; }
  };
  const cancel = {addEventListener(name, handler) { handlers.cancel = handler; }};
  vm.runInNewContext(fs.readFileSync(path.join(folder, 'auth.js'), 'utf8'), {
    document: {getElementById(id) { return {auth: form, site, cancel}[id]; }},
    window: {taskAuth: {
      info: async () => ({host: '<untrusted-host>', realm: 'fixture-realm'}),
      answer(value) { answers.push(value); }
    }}
  });
  await new Promise(setImmediate);
  assert.equal(site.textContent, '<untrusted-host> · fixture-realm');
  let prevented = false;
  handlers.submit({preventDefault() { prevented = true; }});
  assert.equal(prevented, true);
  assert.equal(answers[0].username, 'fixture-user');
  assert.equal(answers[0].password, 'fixture-password');
  assert.equal(form.elements.password.value, '');
  handlers.cancel();
  assert.equal(answers[1], null);
  console.log('Recovered authentication form submits entered values, clears its password, and supports cancellation.');
})().catch(error => {console.error(error); process.exitCode = 1;});
