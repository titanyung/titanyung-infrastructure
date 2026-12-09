Unicode true
!include LogicLib.nsh
!include FileFunc.nsh
!include "StdUtils.nsh"

!ifndef OUTPUT_FILE
  !define OUTPUT_FILE "Titanyung-Task-Uninstall-Old.exe"
!endif
!ifndef LEGACY_PAYLOAD_DIR
  !error "Generate the verified legacy payloads with prepare-legacy-uninstallers.cjs first."
!endif
!include "${LEGACY_PAYLOAD_DIR}/stage-legacy.nsh"

Name "任务管理系统旧版卸载"
OutFile "${OUTPUT_FILE}"
RequestExecutionLevel admin
CRCCheck force
AutoCloseWindow true
Page instfiles
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
VIProductVersion "3.1.2.2"
VIAddVersionKey /LANG=2052 "ProductName" "任务管理系统旧版卸载"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task Legacy Electron Uninstall Recovery"
VIAddVersionKey /LANG=2052 "FileVersion" "3.1.2.2"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

!define LEGACY_GUID "af057fa8-e7cf-5e47-9de3-a5c930593724"
!define LEGACY_INSTALL_KEY "Software\${LEGACY_GUID}"
!define LEGACY_APPS_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${LEGACY_GUID}"

Var taskLegacyDirectory
Var taskLegacyPath
Var taskLegacyMode
Var taskAppsMatch
Var taskStaleLocation
Var taskInstalledHash
Var taskExpectedHash
Var taskExitCode

Function NormalizePath
  Exch $0
  Push $1
  Push $2
  ${If} $0 != ""
    GetFullPathName $1 "$0"
    ${If} $1 != ""
      StrCpy $0 $1
    ${EndIf}
    StrLen $2 $0
    StrCpy $1 $0 1 -1
    ${If} $2 > 3
    ${AndIf} $1 == "\"
      StrCpy $0 $0 -1
    ${EndIf}
  ${EndIf}
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

Function ReadAppsUninstaller
  Push $1
  Push $2
  ReadRegStr $0 SHCTX "${LEGACY_APPS_KEY}" "UninstallString"
  StrCpy $1 $0 1
  ${If} $1 == '$\"'
    StrCpy $0 $0 "" 1
    StrCpy $1 0
    ${Do}
      StrCpy $2 $0 1 $1
      ${If} $2 == '$\"'
        StrCpy $0 $0 $1
        ${Break}
      ${EndIf}
      ${If} $2 == ""
        ${Break}
      ${EndIf}
      IntOp $1 $1 + 1
    ${Loop}
  ${EndIf}
  Push $0
  Call NormalizePath
  Pop $0
  Pop $2
  Pop $1
FunctionEnd

# Distinguish a stale location from an existing or inaccessible installation.
Function IsMissingPath
  Exch $0
  Push $1
  System::Call 'kernel32::GetFileAttributesW(w r0) i.r1 ?e'
  Pop $0
  ${If} $1 == -1
    ${If} $0 == 2
    ${OrIf} $0 == 3
      StrCpy $0 1
      Goto done
    ${EndIf}
  ${EndIf}
  StrCpy $0 0
done:
  Pop $1
  Exch $0
FunctionEnd

Function RefuseConflictingLocation
  MessageBox MB_OK|MB_ICONSTOP "旧版的安装记录指向另一个位置。请确认以下路径。$\r$\n$0" /SD IDOK
  SetErrorLevel 7
  Quit
FunctionEnd

Function ReadLegacyLocation
  ReadRegStr $0 SHCTX "${LEGACY_INSTALL_KEY}" "InstallLocation"
  Push $0
  Call NormalizePath
  Pop $0
FunctionEnd

Function CheckRegisteredLocations
  StrCpy $taskAppsMatch 0
  StrCpy $taskStaleLocation ""
  SetRegView 32
  Call ReadAppsUninstaller
  ${If} $0 == $taskLegacyPath
    StrCpy $taskAppsMatch 1
  ${EndIf}

  SetRegView 64
  Call ReadAppsUninstaller
  ${If} $0 == $taskLegacyPath
    StrCpy $taskAppsMatch 1
  ${ElseIf} $0 != ""
    ${GetParent} "$0" $1
    Push $1
    Call IsMissingPath
    Pop $1
    ${If} $1 != 1
      Call RefuseConflictingLocation
    ${EndIf}
    StrCpy $taskStaleLocation $0
  ${EndIf}

  Call ReadLegacyLocation
  ${If} $0 != ""
  ${AndIf} $0 != $taskLegacyDirectory
    Push $0
    Call IsMissingPath
    Pop $1
    ${If} $1 != 1
      Call RefuseConflictingLocation
    ${EndIf}
    StrCpy $taskStaleLocation $0
  ${EndIf}

  ${If} $taskStaleLocation != ""
  ${AndIf} $taskAppsMatch != 1
    StrCpy $0 $taskStaleLocation
    Call RefuseConflictingLocation
  ${EndIf}
FunctionEnd

Function CleanMatchingRegistryEntries
  Call ReadLegacyLocation
  ${If} $0 == $taskLegacyDirectory
    DeleteRegKey SHCTX "${LEGACY_INSTALL_KEY}"
  ${EndIf}
  Call ReadAppsUninstaller
  ${If} $0 == $taskLegacyPath
    DeleteRegKey SHCTX "${LEGACY_APPS_KEY}"
  ${EndIf}
FunctionEnd

Function RequireLocalUninstaller
  # The normal uninstaller recursively removes its installation directory.
  System::Call 'kernel32::GetFileAttributesW(w "$taskLegacyDirectory") i.r1'
  System::Call 'kernel32::GetFileAttributesW(w "$taskLegacyPath") i.r2'
  IntOp $1 $1 | $2
  IntOp $1 $1 & 0x400
  ${If} $1 != 0
    MessageBox MB_OK|MB_ICONSTOP "旧版目录或卸载器已重定向，或已无法读取。请确认原安装位置。" /SD IDOK
    SetErrorLevel 7
    Quit
  ${EndIf}
FunctionEnd

Section
  SetRegView 64
  SetShellVarContext all
  StrCpy $taskLegacyMode "/allusers"
  StrCpy $taskLegacyDirectory "$PROGRAMFILES64\Titanyung Task"
  StrCpy $taskLegacyPath "$taskLegacyDirectory\Uninstall Titanyung Task.exe"
  ${IfNot} ${FileExists} "$taskLegacyPath"
    SetShellVarContext current
    StrCpy $taskLegacyMode "/currentuser"
    StrCpy $0 "$LOCALAPPDATA\Programs"
    StrCpy $2 0
    System::Call 'shell32::SHGetKnownFolderPath(g "{5CD7AEE2-2219-4A67-B85D-6C9CE15660CB}", i 0, p 0, *p .r2) i.r1'
    ${If} $1 == 0
      System::Call 'kernel32::lstrcpynW(w .r0, p r2, i ${NSIS_MAX_STRLEN}) p'
    ${EndIf}
    ${If} $2 != 0
      System::Call 'ole32::CoTaskMemFree(p r2)'
    ${EndIf}
    StrCpy $taskLegacyDirectory "$0\Titanyung Task"
    StrCpy $taskLegacyPath "$taskLegacyDirectory\Uninstall Titanyung Task.exe"
  ${EndIf}
  ${IfNot} ${FileExists} "$taskLegacyPath"
    MessageBox MB_OK|MB_ICONSTOP "在默认的计算机和当前用户安装目录中找不到旧版卸载器。" /SD IDOK
    SetErrorLevel 5
    Quit
  ${EndIf}
  Call RequireLocalUninstaller
  Call CheckRegisteredLocations

  DetailPrint "正在核对旧版卸载器。"
  ${StdUtils.HashFile} $taskInstalledHash "SHA2-512" "$taskLegacyPath"
  InitPluginsDir
  StrCpy $taskExpectedHash ""
  ClearErrors
  !insertmacro StageKnownLegacyUninstaller
  ${If} $taskExpectedHash == ""
    ${StdUtils.HashFile} $0 "SHA2-256" "$taskLegacyPath"
    MessageBox MB_OK|MB_ICONSTOP "此文件与已知旧版卸载器不匹配。$\r$\nSHA-256 $0" /SD IDOK
    SetErrorLevel 3
    Quit
  ${EndIf}
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "无法解压临时卸载器。请检查系统临时目录和磁盘空间。" /SD IDOK
    SetErrorLevel 4
    Quit
  ${EndIf}
  ${StdUtils.HashFile} $0 "SHA2-512" "$PLUGINSDIR\task-legacy-uninstall.exe"
  ${If} $0 != "$taskExpectedHash"
    MessageBox MB_OK|MB_ICONSTOP "临时卸载器的文件校验失败。请重新下载此工具。" /SD IDOK
    SetErrorLevel 4
    Quit
  ${EndIf}

  StrCpy $taskExitCode 0
  ${IfNot} ${Silent}
    Call RequireLocalUninstaller
    Call CheckRegisteredLocations
    DetailPrint "正在打开旧版卸载确认。"
    ClearErrors
    # NSIS needs _?= before the final /D= override read by the Electron uninstaller.
    ExecWait '"$PLUGINSDIR\task-legacy-uninstall.exe" $taskLegacyMode _?=$taskLegacyDirectory /D=$taskLegacyDirectory' $taskExitCode
    ${If} ${Errors}
      MessageBox MB_OK|MB_ICONSTOP "无法启动临时卸载器。请检查 Windows 安全软件提示。" /SD IDOK
      SetErrorLevel 6
      Quit
    ${EndIf}
    Push $taskLegacyDirectory
    Call IsMissingPath
    Pop $0
    ${If} $0 == 1
      Call CleanMatchingRegistryEntries
      SetRegView 32
      Call CleanMatchingRegistryEntries
    ${EndIf}
  ${EndIf}
  SetErrorLevel $taskExitCode
SectionEnd
