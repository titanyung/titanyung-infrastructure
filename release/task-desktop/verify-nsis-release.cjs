'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const {inspect, embeddedUninstallers} = require('./fix-nsis-uninstaller.cjs');
for (const file of process.argv.slice(2)) {
  const data = fs.readFileSync(file);
  const outer = inspect(data);
  if (outer.actual !== outer.stored) throw new Error('Installer CRC mismatch');
  const uninstallers = embeddedUninstallers(data);
  if (uninstallers.length !== 1) throw new Error('Expected one embedded uninstaller');
  const inner = inspect(uninstallers[0]);
  if (inner.actual !== inner.stored) throw new Error('Embedded uninstaller CRC mismatch');
  console.log(JSON.stringify({file, installer_crc_valid: true, uninstaller_crc_valid: true,
    uninstaller_sha256: crypto.createHash('sha256').update(uninstallers[0]).digest('hex')}));
}
