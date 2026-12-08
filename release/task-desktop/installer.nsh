; Match the application image exactly. The upstream directory-prefix query can
; include unrelated executables and its shell pipeline depends on local policy.
; nsProcess enumerates Windows processes natively and returns 603 when absent.
!include "nsProcess.nsh"
!ifndef BUILD_UNINSTALLER
!include "${PROJECT_DIR}/legacy-crc-allowlist.nsh"
Var taskLegacyRepairResult
Var taskLegacyCrc0
Var taskLegacyCrc1
Var taskLegacyCrc2
Var taskLegacyCrc3
Var taskLegacyBackup

!macro taskRepairLegacyCopy
  !insertmacro taskRepairKnownLegacy "$uninstallerFileNameTemp" "$PLUGINSDIR\crc-repair-backups"
  !insertmacro taskInstallerLog "legacy_crc_check result=$taskLegacyRepairResult"
  ${If} $taskLegacyRepairResult == "failed"
    MessageBox MB_OK|MB_ICONSTOP "无法修复旧卸载器的校验。原安装目录未修改，请查看安装日志。" /SD IDOK
    SetErrorLevel 13
    Quit
  ${EndIf}
!macroend
!endif

!macro taskInstallerLog TEXT
  Push $R8
  Push $R9
  StrCpy $R9 "0"
  IfErrors 0 +2
    StrCpy $R9 "1"
  ClearErrors
  FileOpen $R8 "$TEMP\Titanyung-Task-Install-r3.log" a
  ${IfNot} ${Errors}
    FileWrite $R8 "${TEXT}$\r$\n"
    FileClose $R8
  ${EndIf}
  ${If} $R9 == "1"
    SetErrors
  ${Else}
    ClearErrors
  ${EndIf}
  Pop $R9
  Pop $R8
!macroend

!macro preInit
  Delete "$TEMP\Titanyung-Task-Install-r3.log"
  ClearErrors
  !insertmacro taskInstallerLog "installer_begin exe=$EXEPATH"
!macroend

!macro customInstall
  !insertmacro taskInstallerLog "installation_complete path=$INSTDIR"
!macroend

!macro customCheckAppRunning
  Push $R0

  task_check_app:
    ${nsProcess::FindProcess} "${APP_EXECUTABLE_FILENAME}" $R0
    !insertmacro taskInstallerLog "process_check result=$R0 image=${APP_EXECUTABLE_FILENAME}"
    ${If} $R0 == 0
      MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "$(appRunning)" /SD IDCANCEL IDOK task_close_app
      ${nsProcess::Unload}
      Pop $R0
      Quit

    task_close_app:
      ${nsProcess::CloseProcess} "${APP_EXECUTABLE_FILENAME}" $R0
      Sleep 1000
      ${nsProcess::FindProcess} "${APP_EXECUTABLE_FILENAME}" $R0
      ${If} $R0 == 0
        ${nsProcess::KillProcess} "${APP_EXECUTABLE_FILENAME}" $R0
        Sleep 500
        ${nsProcess::FindProcess} "${APP_EXECUTABLE_FILENAME}" $R0
      ${EndIf}
      ${If} $R0 == 0
        !insertmacro taskInstallerLog "process_still_running result=$R0"
        MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Titanyung Task.exe 仍在运行。请在任务管理器的「详细信息」页结束该进程，然后重试。" /SD IDCANCEL IDRETRY task_check_app
        ${nsProcess::Unload}
        Pop $R0
        Quit
      ${EndIf}
    ${EndIf}

    ; 603 means no matching image. Any other error must not silently skip the
    ; check, because that could overwrite a running executable.
    ${If} $R0 != 603
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Process check failed ($R0). Close Titanyung Task, then retry." /SD IDCANCEL IDRETRY task_check_app
      ${nsProcess::Unload}
      Pop $R0
      Quit
    ${EndIf}

  ${nsProcess::Unload}
  Pop $R0
!macroend
