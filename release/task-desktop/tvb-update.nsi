Unicode true
Name "Titanyung Task TVB 播放更新"
OutFile "/workspace/shared/downloads/titanyung-task/Titanyung-Task-TVB-Update-r6.exe"
RequestExecutionLevel admin
CRCCheck force
ShowInstDetails show
AutoCloseWindow true
!include LogicLib.nsh
!include "StdUtils.nsh"
!include "nsProcess.nsh"
!include "legacy-crc-allowlist.nsh"
!include "tvb-update-hashes.nsh"

Var taskAppPath
Var taskArchive
Var taskPending
Var taskBackup
Var taskLegacyRepairResult
Var taskLegacyCrc0
Var taskLegacyCrc1
Var taskLegacyCrc2
Var taskLegacyCrc3
Var taskLegacyBackup
Var taskCurrentHash

Section
  SetRegView 64
  SetShellVarContext all
  ReadRegStr $taskAppPath HKLM "Software\af057fa8-e7cf-5e47-9de3-a5c930593724" InstallLocation
  ${If} $taskAppPath == ""
    ReadRegStr $taskAppPath HKCU "Software\af057fa8-e7cf-5e47-9de3-a5c930593724" InstallLocation
  ${EndIf}
  ${If} $taskAppPath == ""
    StrCpy $taskAppPath "$PROGRAMFILES64\Titanyung Task"
  ${EndIf}
  StrCpy $taskArchive "$taskAppPath\resources\app.asar"
  StrCpy $taskPending "$taskAppPath\resources\.app-r6.pending"

  DetailPrint "正在核对已安装的签名运行库和应用版本。"
  ${StdUtils.HashFile} $R0 "SHA2-512" "$taskAppPath\Titanyung Task.exe"
  ${If} $R0 != "${EXPECTED_RUNTIME_SHA512}"
    Goto unsupported_version
  ${EndIf}
  ${StdUtils.HashFile} $R0 "SHA2-512" "$taskAppPath\Titanyung Task.exe.sig"
  ${If} $R0 != "${EXPECTED_SIG_SHA512}"
    Goto unsupported_version
  ${EndIf}
  ${StdUtils.HashFile} $taskCurrentHash "SHA2-512" "$taskArchive"
  ${If} $taskCurrentHash != "${PREVIOUS_ASAR_SHA512}"
  ${AndIf} $taskCurrentHash != "${R5_ASAR_SHA512}"
  ${AndIf} $taskCurrentHash != "${UPDATED_ASAR_SHA512}"
    Goto unsupported_version
  ${EndIf}

  wait_for_exit:
    ${nsProcess::FindProcess} "Titanyung Task.exe" $R0
    ${If} $R0 == 0
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "请关闭任务管理系统和所有 TVB 窗口，再点击「重试」更新。" /SD IDCANCEL IDRETRY wait_for_exit
      SetErrorLevel 2
      Quit
    ${ElseIf} $R0 != 603
      MessageBox MB_OK|MB_ICONSTOP "无法检查任务管理系统进程（错误 $R0），未更新应用文件。" /SD IDOK
      SetErrorLevel 3
      Quit
    ${EndIf}
    ${nsProcess::Unload}

  ; Check again after waiting for the user to close the application.
  ${StdUtils.HashFile} $R0 "SHA2-512" "$taskArchive"
  ${If} $R0 != $taskCurrentHash
    Goto unsupported_version
  ${EndIf}

  !insertmacro taskRepairKnownLegacy "$taskAppPath\Uninstall Titanyung Task.exe" "$APPDATA\Titanyung-Task-Repair"
  ${If} $taskLegacyRepairResult == "failed"
    MessageBox MB_OK|MB_ICONSTOP "卸载器校验修复未完成，应用文件尚未更新。请关闭安装器后重试。" /SD IDOK
    SetErrorLevel 4
    Quit
  ${EndIf}
  ${If} $taskCurrentHash == "${UPDATED_ASAR_SHA512}"
    Goto update_complete
  ${EndIf}

  CreateDirectory "$APPDATA\Titanyung-Task-Repair"
  StrCpy $taskBackup "$APPDATA\Titanyung-Task-Repair\app-before-r6-$taskCurrentHash.asar"
  IfFileExists "$taskBackup" backup_exists
    ClearErrors
    CopyFiles /SILENT "$taskArchive" "$taskBackup"
    IfErrors update_failed
  backup_exists:
    ${StdUtils.HashFile} $R0 "SHA2-512" "$taskBackup"
    ${If} $R0 != $taskCurrentHash
      Goto update_failed
    ${EndIf}
  InitPluginsDir
  File /oname=$PLUGINSDIR\app-r6.asar "artifacts/app.asar"
  ${StdUtils.HashFile} $R0 "SHA2-512" "$PLUGINSDIR\app-r6.asar"
  ${If} $R0 != "${UPDATED_ASAR_SHA512}"
    Goto update_failed
  ${EndIf}
  IfFileExists "$taskPending" pending_exists
    ClearErrors
    CopyFiles /SILENT "$PLUGINSDIR\app-r6.asar" "$taskPending"
    IfErrors update_failed
  pending_exists:
    ${StdUtils.HashFile} $R0 "SHA2-512" "$taskPending"
    ${If} $R0 != "${UPDATED_ASAR_SHA512}"
      Goto update_failed
    ${EndIf}
  System::Call 'kernel32::MoveFileExW(w "$taskPending", w "$taskArchive", i 9)i.r0?e'
  Pop $R1
  ${If} $0 == 0
    MessageBox MB_OK|MB_ICONSTOP "无法替换应用文件（Windows 错误 $R1）。原应用文件已保留，请关闭程序后重试。" /SD IDOK
    SetErrorLevel 5
    Quit
  ${EndIf}
  ${StdUtils.HashFile} $R0 "SHA2-512" "$taskArchive"
  ${If} $R0 != "${UPDATED_ASAR_SHA512}"
    CopyFiles /SILENT "$taskBackup" "$taskPending"
    System::Call 'kernel32::MoveFileExW(w "$taskPending", w "$taskArchive", i 9)i.r0'
    MessageBox MB_OK|MB_ICONSTOP "更新后校验未通过，已尝试恢复原文件。备份位于 $APPDATA\Titanyung-Task-Repair。" /SD IDOK
    SetErrorLevel 6
    Quit
  ${EndIf}
  update_complete:
    MessageBox MB_OK|MB_ICONINFORMATION "TVB 播放更新 r6 已完成。安装位置：$taskAppPath。请重新打开任务管理系统。若仍报错，在「导航 → 播放诊断」复制结果。" /SD IDOK
    SetErrorLevel 0
    Quit
  unsupported_version:
    MessageBox MB_OK|MB_ICONSTOP "当前运行库或应用文件不匹配，未更新应用文件。请提供当前安装版本。" /SD IDOK
    SetErrorLevel 7
    Quit
  update_failed:
    MessageBox MB_OK|MB_ICONSTOP "备份或暂存文件校验未通过，原应用文件已保留。备份目录：$APPDATA\Titanyung-Task-Repair。" /SD IDOK
    SetErrorLevel 8
SectionEnd
