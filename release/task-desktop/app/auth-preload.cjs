'use strict';

const {contextBridge, ipcRenderer} = require('electron');
contextBridge.exposeInMainWorld('taskAuth', {
  info: () => ipcRenderer.invoke('task-auth-info'),
  answer: credentials => ipcRenderer.invoke('task-auth-answer', credentials)
});
