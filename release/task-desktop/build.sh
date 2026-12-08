#!/bin/sh
set -eu

release_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
payload_dir=${1:?pass unpacked Windows payload directory}
tools_dir=${2:?pass build tools node_modules directory}
output_dir=${3:?pass output directory}
release_mode=${4:-production}

if [ "$release_mode" = production ]; then
  "${EVS_PYTHON:-python3}" -m castlabs_evs.vmp --no-ask verify-pkg --name-hint 'Titanyung Task' "$payload_dir"
elif [ "$release_mode" != candidate ]; then
  printf '%s\n' 'Mode must be production or candidate' >&2
  exit 2
fi

# The upstream NSIS parser can extract the generated uninstaller on Linux.
# Use that parser in place of Wine; this changes only the local build tool.
node - "$tools_dir" "$release_dir" <<'JS'
const fs = require('node:fs');
const path = require('node:path');
const tools = process.argv[2];
const crcFixer = path.join(process.argv[3], 'fix-nsis-uninstaller.cjs');
const pkg = require(path.join(tools, 'app-builder-lib/package.json'));
if (pkg.version !== '26.18.0') throw new Error('Expected app-builder-lib 26.18.0');
if (process.platform === 'linux') {
  const file = path.join(tools, 'app-builder-lib/out/targets/nsis/NsisTarget.js');
  const source = fs.readFileSync(file, 'utf8');
  const original = 'if ((0, macosVersion_1.isMacOsCatalina)()) {';
  const replacement = 'if (process.platform !== "win32") {';
  if (source.includes(original)) fs.writeFileSync(file, source.replace(original, replacement));
  else if (!source.includes(replacement)) throw new Error('Unexpected NSIS build tool version');
  const readerCall = 'await nsisUtil_1.UninstallerReader.exec(installerPath, uninstallerPath);';
  const patched = fs.readFileSync(file, 'utf8');
  const repairCall = 'await require(' + JSON.stringify(crcFixer) + ').fixUninstaller(uninstallerPath);';
  if (!patched.includes(repairCall)) {
    if (patched.split(readerCall).length !== 2) throw new Error('Unexpected uninstaller build path');
    fs.writeFileSync(file, patched.replace(readerCall, readerCall + '\n                ' + repairCall));
  }
}
JS

node "$release_dir/generate-legacy-repair.cjs"
node "$release_dir/configure-nsis.cjs" "$tools_dir"

"$tools_dir/.bin/electron-builder" --projectDir "$release_dir" \
  --config "$release_dir/electron-builder.json" --win nsis --x64 --publish never \
  --prepackaged "$payload_dir" "-c.directories.output=$output_dir"

for task_setup in "$output_dir"/Titanyung-Task-Setup-*-windows-x64.exe; do
  node "$release_dir/verify-nsis-release.cjs" "$task_setup"
done

if [ "$release_mode" = production ]; then
  "${EVS_PYTHON:-python3}" -m castlabs_evs.vmp --no-ask verify-pkg --name-hint 'Titanyung Task' "$payload_dir"
fi
