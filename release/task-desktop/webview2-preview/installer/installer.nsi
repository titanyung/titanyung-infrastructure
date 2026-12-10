Unicode true
!include LogicLib.nsh
!include WordFunc.nsh
!include x64.nsh

!ifndef APP_SOURCE_DIR
  !error "Set APP_SOURCE_DIR to the self-contained win-x64 publish directory."
!endif
!ifndef EXISTING_WEBVIEW2_ONLY
  !ifndef WEBVIEW2_RUNTIME_INSTALLER
    !error "Set WEBVIEW2_RUNTIME_INSTALLER to the Microsoft x64 Evergreen offline installer."
  !endif
!endif
!ifndef APP_EXE
  !define APP_EXE "TaskWebView2Preview.exe"
!endif
!if ! /FileExists "${APP_SOURCE_DIR}\${APP_EXE}"
  !error "APP_EXE was not found in APP_SOURCE_DIR."
!endif
!ifndef APP_VERSION
  !define APP_VERSION "3.1.7"
!endif
!ifndef OUTPUT_FILE
  !define OUTPUT_FILE "Titanyung-Task-WebView2-Preview-Setup-windows-x64.exe"
!endif

!define PREVIEW_NAME "任务管理系统"
!define PREVIEW_DIR "Titanyung Task WebView2 Preview"
!define PREVIEW_UNINSTALLER "Uninstall Titanyung Task WebView2 Preview.exe"
!define PREVIEW_UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\TitanyungTaskWebView2Preview"
!define APP_LINK "任务管理系统.lnk"
!define REMOVE_LINK "卸载任务管理系统.lnk"
!define LEGACY_PREVIEW_LINK "任务管理系统 WebView2 预览.lnk"
!define LEGACY_PREVIEW_REMOVE_LINK "卸载 WebView2 预览.lnk"
!define RUNTIME_EXE "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
# Microsoft Learn: WebView2 distribution, Detect if a WebView2 Runtime is already installed.
!define RUNTIME_REGISTRY_KEY "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Name "${PREVIEW_NAME}"
Icon "../app/Task.ico"
UninstallIcon "../app/Task.ico"
OutFile "${OUTPUT_FILE}"
RequestExecutionLevel user
CRCCheck force
SetCompressor lzma
InstallDir "$LOCALAPPDATA\Programs\${PREVIEW_DIR}"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles
ShowInstDetails show
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey /LANG=2052 "ProductName" "${PREVIEW_NAME}"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task WebView2 Preview Installer"
VIAddVersionKey /LANG=2052 "FileVersion" "${APP_VERSION}.0"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

Var processState
Var runtimeVersion
!ifndef EXISTING_WEBVIEW2_ONLY
  Var runtimeExit
  Var runtimeFailure
!endif
Var stageDir
Var backupDir
Var publicDesktop
Var desktopShortcut
Var previousDesktopShortcut
Var shortcutPath
Var shortcutTarget
Var shortcutState

!include "maintenance.nsh"
!insertmacro DefineMaintenance ""
!insertmacro DefineMaintenance "un."

!macro DefineShortcutInspection prefix
Function ${prefix}InspectShortcut
  StrCpy $shortcutState "missing"
  ${IfNot} ${FileExists} "$shortcutPath"
    Return
  ${EndIf}

  StrCpy $shortcutState "foreign"
  # Read Unicode shortcuts through ShellLink, as WScript can miss Chinese filenames.
  System::Call 'ole32::CoCreateInstance(g "{00021401-0000-0000-C000-000000000046}", p 0, i 1, g "{000214F9-0000-0000-C000-000000000046}", *p .r0)i.r1'
  ${If} $1 != 0
    Return
  ${EndIf}
  System::Call '$0->0(g "{0000010B-0000-0000-C000-000000000046}", *p .r2)i.r1'
  ${If} $1 = 0
    System::Call '$2->5(w "$shortcutPath", i 0)i.r1'
    ${If} $1 = 0
      System::Call '$0->3(w .r3, i ${NSIS_MAX_STRLEN}, p 0, i 4)i.r1'
      ${If} $1 = 0
      ${AndIf} $3 == "$shortcutTarget"
        StrCpy $shortcutState "owned"
      ${EndIf}
    ${EndIf}
    System::Call '$2->2()'
  ${EndIf}
  System::Call '$0->2()'
FunctionEnd
!macroend

!insertmacro DefineShortcutInspection ""
!insertmacro DefineShortcutInspection "un."

!macro InspectShortcut prefix path target
  StrCpy $shortcutPath "${path}"
  StrCpy $shortcutTarget "${target}"
  Call ${prefix}InspectShortcut
!macroend

!macro CreatePreviewLink path target
  !insertmacro InspectShortcut "" "${path}" "${target}"
  ${If} $shortcutState != "foreign"
    CreateShortCut "$shortcutPath" "$shortcutTarget" "" "$INSTDIR\${APP_EXE}" 0
  ${EndIf}
!macroend

!macro RemoveOwnedPreviewLink path target
  !insertmacro InspectShortcut "" "${path}" "${target}"
  ${If} $shortcutState == "owned"
    Delete "$shortcutPath"
  ${EndIf}
!macroend

!macro QueueOwnedPreviewLink path target
  !insertmacro InspectShortcut "un." "${path}" "${target}"
  ${If} $shortcutState == "owned"
    Push "$shortcutPath"
  ${EndIf}
!macroend

!macro GetPublicDesktop
  SetShellVarContext all
  StrCpy $publicDesktop "$DESKTOP"
  SetShellVarContext current
!macroend

Function CreatePreviewDesktopShortcut
  !insertmacro GetPublicDesktop
  StrCpy $desktopShortcut ""
  ${If} $DESKTOP == ""
  ${OrIf} $DESKTOP == "$publicDesktop"
    Return
  ${EndIf}
  ReadRegStr $previousDesktopShortcut HKCU "${PREVIEW_UNINSTALL_KEY}" "DesktopShortcut"
  ClearErrors

  ${IfNot} ${FileExists} "$publicDesktop\${APP_LINK}"
    !insertmacro InspectShortcut "" "$DESKTOP\${APP_LINK}" "$INSTDIR\${APP_EXE}"
    ${If} $shortcutState == "missing"
      StrCpy $desktopShortcut "${APP_LINK}"
      Goto desktop_create
    ${EndIf}
    ${If} $shortcutState == "owned"
    ${AndIf} $previousDesktopShortcut == "${APP_LINK}"
      StrCpy $desktopShortcut "${APP_LINK}"
      Goto desktop_create
    ${EndIf}
  ${EndIf}
  ${IfNot} ${FileExists} "$publicDesktop\${LEGACY_PREVIEW_LINK}"
    !insertmacro InspectShortcut "" "$DESKTOP\${LEGACY_PREVIEW_LINK}" "$INSTDIR\${APP_EXE}"
    ${If} $shortcutState != "foreign"
      StrCpy $desktopShortcut "${LEGACY_PREVIEW_LINK}"
      Goto desktop_create
    ${EndIf}
  ${EndIf}
  DetailPrint "桌面已有同名快捷方式。"
  ${If} $previousDesktopShortcut == "${APP_LINK}"
    !insertmacro InspectShortcut "" "$DESKTOP\${APP_LINK}" "$INSTDIR\${APP_EXE}"
    ${If} $shortcutState == "owned"
      StrCpy $desktopShortcut "${APP_LINK}"
    ${EndIf}
  ${EndIf}
  Return

  desktop_create:
    CreateShortCut "$DESKTOP\$desktopShortcut" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
    IfErrors desktop_done
    ${If} $desktopShortcut == "${APP_LINK}"
      !insertmacro RemoveOwnedPreviewLink "$DESKTOP\${LEGACY_PREVIEW_LINK}" "$INSTDIR\${APP_EXE}"
    ${ElseIf} $previousDesktopShortcut == "${APP_LINK}"
      !insertmacro RemoveOwnedPreviewLink "$DESKTOP\${APP_LINK}" "$INSTDIR\${APP_EXE}"
    ${EndIf}
  desktop_done:
FunctionEnd

!macro ReadRuntimeVersion hive view
  SetRegView ${view}
  ReadRegStr $0 ${hive} "${RUNTIME_REGISTRY_KEY}" "pv"
  ${VersionCompare} "$0" "0.0.0.0" $1
  ${If} $1 = 1
    StrCpy $runtimeVersion $0
    SetRegView 32
    Return
  ${EndIf}
!macroend

Function FindWebView2Runtime
  StrCpy $runtimeVersion ""
  !insertmacro ReadRuntimeVersion HKLM 32
  !insertmacro ReadRuntimeVersion HKCU 32
  !insertmacro ReadRuntimeVersion HKLM 64
  !insertmacro ReadRuntimeVersion HKCU 64
  SetRegView 32
FunctionEnd

Function EnsureWebView2Runtime
  Call FindWebView2Runtime
  ${If} $runtimeVersion != ""
    DetailPrint "已检测到 Microsoft WebView2 Runtime $runtimeVersion。"
    Return
  ${EndIf}

  !ifdef EXISTING_WEBVIEW2_ONLY
  MessageBox MB_OK|MB_ICONSTOP "找不到 Microsoft WebView2 Runtime。此测试包需要系统已有 WebView2 Runtime。" /SD IDOK
  SetErrorLevel 6
  Abort
  !else
  InitPluginsDir
  ClearErrors
  # The redistributable is already compressed and is only needed on machines without the runtime.
  SetCompress off
  File /oname=$PLUGINSDIR\${RUNTIME_EXE} "${WEBVIEW2_RUNTIME_INSTALLER}"
  SetCompress auto
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "无法解压 Microsoft WebView2 Runtime 安装程序。请检查磁盘空间后重新运行安装。" /SD IDOK
    SetErrorLevel 5
    Abort
  ${EndIf}
  runtime_retry:
    Call FindWebView2Runtime
    ${If} $runtimeVersion != ""
      DetailPrint "已检测到 Microsoft WebView2 Runtime $runtimeVersion。"
      Return
    ${EndIf}
    DetailPrint "正在离线安装 Microsoft WebView2 Runtime。"
    ClearErrors
    ExecWait '"$PLUGINSDIR\${RUNTIME_EXE}" /silent /install' $runtimeExit
    ${If} ${Errors}
      StrCpy $runtimeFailure "无法运行 Microsoft WebView2 Runtime 安装程序。"
    ${Else}
      DetailPrint "Microsoft WebView2 Runtime 安装程序返回 $runtimeExit。"
      Call FindWebView2Runtime
      ${If} $runtimeVersion != ""
        DetailPrint "已检测到 Microsoft WebView2 Runtime $runtimeVersion。"
        Return
      ${EndIf}
      StrCpy $runtimeFailure "仍未检测到 Microsoft WebView2 Runtime（安装程序退出码 $runtimeExit）。"
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONSTOP "$runtimeFailure 请点击重试或取消安装。" /SD IDCANCEL IDRETRY runtime_retry
    SetErrorLevel 6
    Abort
  !endif
FunctionEnd

Function .onInit
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_OK|MB_ICONSTOP "此安装包需要 Windows x64。" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  Call AcquireMaintenance
FunctionEnd

Function un.onInit
  Call un.AcquireMaintenance
FunctionEnd

Section
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\${PREVIEW_DIR}"
  StrCpy $stageDir "$INSTDIR.pending"
  StrCpy $backupDir "$INSTDIR.rollback"
  Call WaitForPreviewExit
  Call EnsureWebView2Runtime

  # Restore the previous installation if an earlier setup stopped between moves.
  SetOutPath "$TEMP"
  IfFileExists "$backupDir\*.*" 0 prepare_stage
  IfFileExists "$INSTDIR\*.*" discard_backup
    ClearErrors
    Rename "$backupDir" "$INSTDIR"
    IfErrors swap_failed
    Goto prepare_stage
  discard_backup:
    ClearErrors
    RMDir /r "$backupDir"
    IfErrors swap_failed

  prepare_stage:
    IfFileExists "$stageDir\*.*" 0 unpack_app
    ClearErrors
    RMDir /r "$stageDir"
    IfErrors stage_failed
  unpack_app:
    ClearErrors
    SetOutPath "$stageDir"
    File /r "${APP_SOURCE_DIR}\*.*"
    IfErrors stage_failed
    IfFileExists "$stageDir\${APP_EXE}" 0 stage_failed
    WriteUninstaller "$stageDir\${PREVIEW_UNINSTALLER}"
    IfErrors stage_failed
    SetOutPath "$TEMP"
    Call WaitForPreviewExit

  IfFileExists "$INSTDIR\*.*" 0 promote_stage
    ClearErrors
    Rename "$INSTDIR" "$backupDir"
    IfErrors swap_failed
  promote_stage:
    ClearErrors
    Rename "$stageDir" "$INSTDIR"
    IfErrors restore_after_failure
    SetOutPath "$INSTDIR"
    ClearErrors

    CreateDirectory "$SMPROGRAMS\${PREVIEW_DIR}"
    IfErrors registration_failed
    !insertmacro CreatePreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${APP_LINK}" "$INSTDIR\${APP_EXE}"
    IfErrors registration_failed
    ${If} $shortcutState != "foreign"
      !insertmacro RemoveOwnedPreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${LEGACY_PREVIEW_LINK}" "$INSTDIR\${APP_EXE}"
      IfErrors registration_failed
    ${EndIf}
    !insertmacro CreatePreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${REMOVE_LINK}" "$INSTDIR\${PREVIEW_UNINSTALLER}"
    IfErrors registration_failed
    ${If} $shortcutState != "foreign"
      !insertmacro RemoveOwnedPreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${LEGACY_PREVIEW_REMOVE_LINK}" "$INSTDIR\${PREVIEW_UNINSTALLER}"
      IfErrors registration_failed
    ${EndIf}
    Call CreatePreviewDesktopShortcut
    IfErrors registration_failed
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DisplayName" "${PREVIEW_NAME}"
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\${PREVIEW_UNINSTALLER}"'
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\${PREVIEW_UNINSTALLER}" /S'
    WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DesktopShortcut" "$desktopShortcut"
    WriteRegDWORD HKCU "${PREVIEW_UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${PREVIEW_UNINSTALL_KEY}" "NoRepair" 1
    IfErrors registration_failed
    RMDir /r "$backupDir"
    SetErrorLevel 0
    Goto install_done

  restore_after_failure:
    IfFileExists "$backupDir\*.*" 0 swap_failed
    Rename "$backupDir" "$INSTDIR"
  swap_failed:
    MessageBox MB_OK|MB_ICONSTOP "无法替换 WebView2 预览程序文件。请关闭预览后重新运行安装。" /SD IDOK
    SetErrorLevel 7
    Abort
  stage_failed:
    SetOutPath "$TEMP"
    RMDir /r "$stageDir"
    MessageBox MB_OK|MB_ICONSTOP "无法准备 WebView2 预览程序文件。请检查磁盘空间和目录权限后重试。" /SD IDOK
    SetErrorLevel 8
    Abort
  registration_failed:
    MessageBox MB_OK|MB_ICONSTOP "WebView2 预览程序已复制，但快捷方式或卸载注册未完成。请重新运行安装。" /SD IDOK
    SetErrorLevel 9
    Abort
  install_done:
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\${PREVIEW_DIR}"
  Call un.WaitForPreviewExit
  !insertmacro GetPublicDesktop
  # Record only matching links while their targets still exist.
  Push ""
  ${If} $DESKTOP != ""
  ${AndIf} $DESKTOP != "$publicDesktop"
    ReadRegStr $desktopShortcut HKCU "${PREVIEW_UNINSTALL_KEY}" "DesktopShortcut"
    ${If} $desktopShortcut == "${APP_LINK}"
      !insertmacro QueueOwnedPreviewLink "$DESKTOP\${APP_LINK}" "$INSTDIR\${APP_EXE}"
    ${EndIf}
    !insertmacro QueueOwnedPreviewLink "$DESKTOP\${LEGACY_PREVIEW_LINK}" "$INSTDIR\${APP_EXE}"
  ${EndIf}
  !insertmacro QueueOwnedPreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${APP_LINK}" "$INSTDIR\${APP_EXE}"
  !insertmacro QueueOwnedPreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${REMOVE_LINK}" "$INSTDIR\${PREVIEW_UNINSTALLER}"
  !insertmacro QueueOwnedPreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${LEGACY_PREVIEW_LINK}" "$INSTDIR\${APP_EXE}"
  !insertmacro QueueOwnedPreviewLink "$SMPROGRAMS\${PREVIEW_DIR}\${LEGACY_PREVIEW_REMOVE_LINK}" "$INSTDIR\${PREVIEW_UNINSTALLER}"
  SetOutPath "$TEMP"
  ClearErrors
  RMDir /r "$INSTDIR.pending"
  RMDir /r "$INSTDIR.rollback"
  RMDir /r "$INSTDIR"
  IfFileExists "$INSTDIR\*.*" uninstall_failed
  ${Do}
    Pop $shortcutPath
    ${If} $shortcutPath == ""
      ${ExitDo}
    ${EndIf}
    Delete "$shortcutPath"
  ${Loop}
  RMDir "$SMPROGRAMS\${PREVIEW_DIR}"
  DeleteRegKey HKCU "${PREVIEW_UNINSTALL_KEY}"
  SetErrorLevel 0
  Goto uninstall_done

  uninstall_failed:
    MessageBox MB_OK|MB_ICONSTOP "无法移除 WebView2 预览程序文件。请关闭预览后重新运行卸载。" /SD IDOK
    SetErrorLevel 10
    Abort
  uninstall_done:
SectionEnd
