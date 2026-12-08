'use strict';
const fs = require('node:fs');
const path = require('node:path');
const root = __dirname;
const rows = JSON.parse(fs.readFileSync(path.join(root, 'legacy-uninstallers.json'), 'utf8'));
const lines = [
  '; Generated from exact known legacy uninstaller hashes. Unknown files are never patched.',
  '!macro taskRepairKnownLegacy FILE BACKUPDIR',
  '  Push $R6', '  Push $R7', '  Push $R8', '  Push $R9',
  '  StrCpy $taskLegacyRepairResult "unknown"',
  '  ${StdUtils.HashFile} $R6 "SHA2-512" "${FILE}"',
];
rows.forEach((row, index) => {
  lines.push(`  \${${index ? 'ElseIf' : 'If'}} $R6 == "${row.old_sha512}"`,
    `    StrCpy $R7 "${row.repaired_sha512}"`,
    '    StrCpy $taskLegacyRepairResult "matched"');
  row.crc_bytes.forEach((value, i) => lines.push(`    StrCpy $taskLegacyCrc${i} ${value}`));
});
lines.push('  ${Else}');
for (const row of rows) lines.push(`    \${If} $R6 == "${row.repaired_sha512}"`,
  '      StrCpy $taskLegacyRepairResult "already_repaired"', '    ${EndIf}');
lines.push('  ${EndIf}',
  '  ${If} $taskLegacyRepairResult == "matched"',
  '    StrCpy $taskLegacyBackup "${BACKUPDIR}\\$R6.before-crc-repair"',
  '    CreateDirectory "${BACKUPDIR}"',
  '    IfFileExists "$taskLegacyBackup" task_legacy_verify_backup task_legacy_create_backup',
  '    task_legacy_create_backup:',
  '      ClearErrors',
  '      CopyFiles /SILENT "${FILE}" "$taskLegacyBackup"',
  '      IfErrors task_legacy_repair_failed',
  '    task_legacy_verify_backup:',
  '      ${StdUtils.HashFile} $R8 "SHA2-512" "$taskLegacyBackup"',
  '      ${If} $R8 != $R6', '        Goto task_legacy_repair_failed', '      ${EndIf}',
  '      ClearErrors',
  '      FileOpen $R9 "${FILE}" a',
  '      IfErrors task_legacy_repair_failed',
  '      FileSeek $R9 -4 END',
  ...[0,1,2,3].map(i => `      FileWriteByte $R9 $taskLegacyCrc${i}`),
  '      FileClose $R9',
  '      IfErrors task_legacy_repair_restore',
  '      ${StdUtils.HashFile} $R8 "SHA2-512" "${FILE}"',
  '      ${If} $R8 != $R7', '        Goto task_legacy_repair_restore', '      ${EndIf}',
  '      StrCpy $taskLegacyRepairResult "repaired"',
  '      Goto task_legacy_repair_done',
  '    task_legacy_repair_restore:',
  '      CopyFiles /SILENT "$taskLegacyBackup" "${FILE}"',
  '    task_legacy_repair_failed:',
  '      StrCpy $taskLegacyRepairResult "failed"',
  '    task_legacy_repair_done:',
  '  ${EndIf}',
  '  Pop $R9', '  Pop $R8', '  Pop $R7', '  Pop $R6', '!macroend', ''
);
fs.writeFileSync(path.join(root, 'legacy-crc-allowlist.nsh'), lines.join('\n'));
