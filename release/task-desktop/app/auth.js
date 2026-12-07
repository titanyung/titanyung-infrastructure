'use strict';

const form = document.getElementById('auth');
window.taskAuth.info().then(details => {
  if (details) document.getElementById('site').textContent = [details.host, details.realm].filter(Boolean).join(' · ');
});
form.addEventListener('submit', event => {
  event.preventDefault();
  const {username, password} = form.elements;
  window.taskAuth.answer({username: username.value, password: password.value});
  password.value = '';
});
document.getElementById('cancel').addEventListener('click', () => window.taskAuth.answer(null));
