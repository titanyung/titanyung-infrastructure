'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {crc32, inspect, fixUninstaller} = require('./fix-nsis-uninstaller.cjs');
const rows = require('./legacy-uninstallers.json');

(async () => {
  assert.equal(crc32(Buffer.from('123456789')), 0xcbf43926);
  const fixtureDir = process.argv[2];
  if (!fixtureDir) throw new Error('Pass the directory with extracted public legacy uninstallers');
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'task-nsis-crc-'));
  try {
    for (const row of rows) {
      const original = await fs.readFile(path.join(fixtureDir, `extracted-uninstaller-${row.release}-1.exe`));
      const hash = data => crypto.createHash('sha512').update(data).digest('hex');
      assert.equal(hash(original), row.old_sha512);
      const before = inspect(original);
      assert.notEqual(before.actual, before.stored);
      const target = path.join(temp, row.release + '.exe');
      await fs.writeFile(target, original);
      await fixUninstaller(target);
      const repaired = await fs.readFile(target);
      assert.deepEqual(repaired.subarray(0, -4), original.subarray(0, -4));
      assert.deepEqual([...repaired.subarray(-4)], row.crc_bytes);
      assert.equal(hash(repaired), row.repaired_sha512);
      const after = inspect(repaired);
      assert.equal(after.flags, before.flags);
      assert.equal(after.flags & 4, 0);
      assert.equal(after.actual, after.stored);
      await fixUninstaller(target);
      assert.deepEqual(await fs.readFile(target), repaired);
    }
    const invalid = path.join(temp, 'invalid.exe');
    await fs.writeFile(invalid, 'unrelated file');
    await assert.rejects(fixUninstaller(invalid));
    assert.equal(await fs.readFile(invalid, 'utf8'), 'unrelated file');
    console.log('All four published legacy uninstallers: CRC repair, exact four-byte change, integrity checks and idempotence verified.');
  } finally { await fs.rm(temp, {recursive: true, force: true}); }
})().catch(error => {console.error(error); process.exitCode = 1;});
