const path = require('path');
const packager = require('@electron/packager');

(async () => {
  const root = path.resolve(__dirname, '..', '..');
  const out = process.env.CC_PACKAGE_OUT || path.join(root, 'build', 'win');
  const appName = process.env.CC_PACKAGE_NAME || 'ChainChat';
  const appPaths = await packager({
    dir: __dirname,
    out: out,
    platform: 'win32',
    arch: 'x64',
    name: appName,
    executableName: 'ChainChat',
    appVersion: process.env.CC_APP_VERSION || '1.9.3',
    electronVersion: '28.3.3',
    electronZipDir: path.join(root, 'build'),
    icon: path.join(__dirname, 'assets', 'icon.ico'),
    overwrite: true,
    prune: true,
    asar: false,
    ignore: [
      /^\/node_modules($|\/)/,
    ],
    win32metadata: {
      CompanyName: 'ChainChat',
      FileDescription: 'ChainChat · blockchain encrypted chat',
      ProductName: 'ChainChat',
      InternalName: 'ChainChat',
      OriginalFilename: 'ChainChat.exe',
    },
  });
  console.log(appPaths.join('\n'));
})().catch((e) => { console.error(e); process.exit(1); });
