'use strict';
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(process.argv[2], 'app-builder-lib');
if (require(path.join(root, 'package.json')).version !== '26.18.0') {
  throw new Error('Expected app-builder-lib 26.18.0');
}

function replace(relative, before, after) {
  const file = path.join(root, 'templates/nsis', relative);
  const source = fs.readFileSync(file, 'utf8');
  if (source.includes(after)) return;
  if (source.split(before).length !== 2) throw new Error('Unexpected NSIS template: ' + relative);
  fs.writeFileSync(file, source.replace(before, after));
}

replace('installSection.nsh',
  '  SetDetailsPrint none',
  '  SetDetailsView show\n  SetDetailsPrint both');
replace('installSection.nsh',
  '!insertmacro uninstallOldVersion SHELL_CONTEXT',
  '!insertmacro taskInstallerLog "legacy_uninstall_begin"\n!insertmacro uninstallOldVersion SHELL_CONTEXT\n!insertmacro taskInstallerLog "legacy_uninstall_return result=$R0"');
replace('installSection.nsh',
  '!insertmacro installApplicationFiles',
  '!insertmacro taskInstallerLog "extract_begin path=$INSTDIR"\n!insertmacro installApplicationFiles\n!insertmacro taskInstallerLog "extract_complete"');
replace('include/installUtil.nsh',
  '  !insertmacro copyFile "$uninstallerFileName" "$uninstallerFileNameTemp"',
  '  !insertmacro copyFile "$uninstallerFileName" "$uninstallerFileNameTemp"\n  !insertmacro taskRepairLegacyCopy');
replace('include/installUtil.nsh',
  '      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(appCannotBeClosed)" /SD IDCANCEL IDRETRY OneMoreAttempt',
  '      !insertmacro taskInstallerLog "legacy_uninstall_failed result=$R0 path=$uninstallerFileName"\n' +
  '      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "旧版卸载未能完成（退出码 $R0）。请取消安装，并查看 %TEMP%\\Titanyung-Task-Install-r3.log。" /SD IDCANCEL IDRETRY OneMoreAttempt');
replace('include/extractAppPackage.nsh',
  '    StrCmp $R0 "success" +3\n      MessageBox MB_OK|MB_ICONEXCLAMATION "$(decompressionFailed)$\\n$R0"\n      Quit',
  '    ${If} $R0 != "success"\n' +
  '      !insertmacro taskInstallerLog "zip_extract_failed result=$R0"\n' +
  '      MessageBox MB_OK|MB_ICONEXCLAMATION "$(decompressionFailed)$\\n$R0$\\n日志：%TEMP%\\Titanyung-Task-Install-r3.log"\n      SetErrorLevel 12\n      Quit\n    ${EndIf}');
