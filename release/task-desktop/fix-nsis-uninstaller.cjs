'use strict';
const fs = require('node:fs/promises');
const zlib = require('node:zlib');

const table = Array.from({length: 256}, (_, value) => {
  for (let bit = 0; bit < 8; bit++) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  return value >>> 0;
});
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const value of bytes) crc = table[(crc ^ value) & 255] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
function inspect(bytes) {
  if (bytes.toString('ascii', 0, 2) !== 'MZ') throw new Error('Expected PE executable');
  const magic = Buffer.from('efbeadde4e756c6c736f6674496e7374', 'hex');
  const offset = bytes.indexOf(magic) - 4;
  if (offset < 512 || offset % 512 || bytes.length < offset + 32) throw new Error('Invalid NSIS header');
  const flags = bytes.readUInt32LE(offset);
  if ((flags & ~31) || (flags & 4)) throw new Error('NSIS CRC verification must remain enabled');
  const length = bytes.readUInt32LE(offset + 24);
  if (offset + length !== bytes.length) throw new Error('Unexpected NSIS executable length');
  const actual = crc32(bytes.subarray(512, -4));
  return {flags, offset, stored: bytes.readUInt32LE(bytes.length - 4), actual};
}
async function fixUninstaller(file) {
  const bytes = await fs.readFile(file);
  const info = inspect(bytes);
  if (!(info.flags & 1)) throw new Error('Expected an NSIS uninstaller');
  if (info.actual !== info.stored) {
    bytes.writeUInt32LE(info.actual, bytes.length - 4);
    await fs.writeFile(file, bytes);
  }
  const check = inspect(await fs.readFile(file));
  if (check.actual !== check.stored) throw new Error('Uninstaller CRC read-back failed');
}
function embeddedUninstallers(bytes) {
  const info = inspect(bytes);
  if (info.actual !== info.stored) throw new Error('Installer CRC is invalid');
  const files = [];
  let cursor = info.offset + 28;
  while (cursor + 4 <= bytes.length - 4) {
    const size = bytes.readUInt32LE(cursor);
    const length = size & 0x7fffffff;
    cursor += 4;
    if (!length || cursor + length > bytes.length - 4) break;
    let data = bytes.subarray(cursor, cursor + length);
    cursor += length;
    if (size & 0x80000000) data = zlib.inflateRawSync(data);
    if (data.toString('ascii', 0, 2) !== 'MZ') continue;
    try { if (inspect(data).flags & 1) files.push(data); } catch {}
  }
  return files;
}
module.exports = {crc32, inspect, fixUninstaller, embeddedUninstallers};
if (require.main === module) fixUninstaller(process.argv[2]).catch(error => {console.error(error.message); process.exitCode = 1;});
