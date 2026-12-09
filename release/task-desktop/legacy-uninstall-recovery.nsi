Unicode true
!include LogicLib.nsh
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
VIProductVersion "3.1.2.1"
VIAddVersionKey /LANG=2052 "ProductName" "任务管理系统旧版卸载"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task Legacy Electron Uninstall Recovery"
VIAddVersionKey /LANG=2052 "FileVersion" "3.1.2.1"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

!define LEGACY_INSTALL_KEY "Software\af057fa8-e7cf-5e47-9de3-a5c930593724"

Var taskLegacyDirectory
Var taskLegacyPath
Var taskInstalledHash
Var taskExpectedHash
Var taskExitCode

Function RequireMachineInstallLocation
  ReadRegStr $0 HKLM "${LEGACY_INSTALL_KEY}" "InstallLocation"
  ${If} $0 != "$taskLegacyDirectory"
    MessageBox MB_OK|MB_ICONSTOP "旧版的计算机安装记录与卸载器目录不匹配。请从 Windows 的已安装应用确认旧版路径。" /SD IDOK
    SetErrorLevel 7
    Quit
  ${EndIf}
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
  StrCpy $taskLegacyDirectory "$PROGRAMFILES64\Titanyung Task"
  StrCpy $taskLegacyPath "$taskLegacyDirectory\Uninstall Titanyung Task.exe"
  ${IfNot} ${FileExists} "$taskLegacyPath"
    MessageBox MB_OK|MB_ICONSTOP "找不到旧版卸载器。请确认旧程序的安装目录。$\r$\n$taskLegacyPath" /SD IDOK
    SetErrorLevel 5
    Quit
  ${EndIf}
  Call RequireMachineInstallLocation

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
    Call RequireMachineInstallLocation
    DetailPrint "正在打开旧版卸载确认。"
    ClearErrors
    ExecWait '"$PLUGINSDIR\task-legacy-uninstall.exe" /allusers _?=$taskLegacyDirectory' $taskExitCode
    ${If} ${Errors}
      MessageBox MB_OK|MB_ICONSTOP "无法启动临时卸载器。请检查 Windows 安全软件提示。" /SD IDOK
      SetErrorLevel 6
      Quit
    ${EndIf}
  ${EndIf}
  SetErrorLevel $taskExitCode
SectionEnd
