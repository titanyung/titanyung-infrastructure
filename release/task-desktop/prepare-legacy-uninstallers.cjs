'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const {fixUninstaller, inspect} = require('./fix-nsis-uninstaller.cjs');
const releases = require('./legacy-uninstallers.json');

const sha512 = bytes => crypto.createHash('sha512').update(bytes).digest('hex');

async function prepare(fixtures, output) {
  if (!fixtures || !output) throw new Error('Pass the extracted legacy fixture directory and a new output directory.');
  await fs.mkdir(output, {recursive: true});
  const lines = ['; Generated from verified original releases.', '!macro StageKnownLegacyUninstaller'];

  for (const [index, release] of releases.entries()) {
    const name = `uninstall-${release.release}.exe`;
    const source = path.join(fixtures, `extracted-uninstaller-${release.release}-1.exe`);
    const target = path.join(output, name);
    const original = await fs.readFile(source);
    assert.equal(sha512(original), release.old_sha512, `Unexpected ${release.release} original`);
    await fs.writeFile(target, original, {flag: 'wx'});
    await fixUninstaller(target);
    const prepared = await fs.readFile(target);
    assert.deepEqual(prepared.subarray(0, -4), original.subarray(0, -4));
    assert.equal(sha512(prepared), release.repaired_sha512, `Unexpected ${release.release} payload`);
    const info = inspect(prepared);
    assert.equal(info.actual, info.stored);
    lines.push(
      `  \${${index ? 'ElseIf' : 'If'}} $taskInstalledHash == "${release.old_sha512}"`,
      `  \${OrIf} $taskInstalledHash == "${release.repaired_sha512}"`,
      `    StrCpy $taskExpectedHash "${release.repaired_sha512}"`,
      `    File "/oname=$PLUGINSDIR\\task-legacy-uninstall.exe" "\${LEGACY_PAYLOAD_DIR}/${name}"`
    );
  }
  lines.push('  ${EndIf}', '!macroend', '');
  await fs.writeFile(path.join(output, 'stage-legacy.nsh'), lines.join('\n'), {flag: 'wx'});
}

prepare(process.argv[2], process.argv[3]).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
