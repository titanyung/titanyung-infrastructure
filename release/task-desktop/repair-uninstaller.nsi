Unicode true
Name "Titanyung Task 卸载器修复"
OutFile "/workspace/shared/downloads/titanyung-task/Titanyung-Task-Uninstaller-Repair-3.1.2.exe"
RequestExecutionLevel admin
CRCCheck force
ShowInstDetails show
AutoCloseWindow true
!include LogicLib.nsh
!include "StdUtils.nsh"
!include "legacy-crc-allowlist.nsh"
Var taskLegacyRepairResult
Var taskLegacyCrc0
Var taskLegacyCrc1
Var taskLegacyCrc2
Var taskLegacyCrc3
Var taskLegacyPath
Var taskLegacyBackup
Section
  SetRegView 64
  SetShellVarContext all
  StrCpy $taskLegacyPath "$PROGRAMFILES64\Titanyung Task\Uninstall Titanyung Task.exe"
  IfFileExists "$taskLegacyPath" 0 not_found
  DetailPrint "正在核对旧卸载器并备份原文件。"
  !insertmacro taskRepairKnownLegacy "$taskLegacyPath" "$APPDATA\Titanyung-Task-Repair"
  ${If} $taskLegacyRepairResult == "repaired"
  ${OrIf} $taskLegacyRepairResult == "already_repaired"
    MessageBox MB_OK|MB_ICONINFORMATION "旧卸载器校验已修复。请重新运行刚才下载的 r3 安装器。原文件备份保存在 $APPDATA\Titanyung-Task-Repair。" /SD IDOK
    SetErrorLevel 0
    Quit
  ${ElseIf} $taskLegacyRepairResult == "unknown"
    MessageBox MB_OK|MB_ICONSTOP "旧卸载器哈希不匹配，未修改文件。请提供该文件的 SHA-256。" /SD IDOK
    SetErrorLevel 3
    Quit
  ${Else}
    MessageBox MB_OK|MB_ICONSTOP "修复未完成。请先取消安装器并关闭旧卸载器，再运行本工具。备份目录：$APPDATA\Titanyung-Task-Repair。" /SD IDOK
    SetErrorLevel 4
    Quit
  ${EndIf}
  not_found:
    MessageBox MB_OK|MB_ICONSTOP "没有找到 C:\Program Files\Titanyung Task 下的旧卸载器，未修改文件。" /SD IDOK
    SetErrorLevel 5
SectionEnd
