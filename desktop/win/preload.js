const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('CCDesktop', {
  platform: process.platform,
  saveFile: (name, base64, ask) => ipcRenderer.invoke('cc-save-file', { name, base64, ask: !!ask }),
  openExternal: (url) => ipcRenderer.invoke('cc-open-external', { url }),
  installAndQuit: (file) => ipcRenderer.invoke('cc-install-and-quit', { file }),
  revealFile: (path) => ipcRenderer.invoke('cc-reveal-file', { path }),
});
