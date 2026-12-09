Unicode true
!include LogicLib.nsh
!include "StdUtils.nsh"
!include "legacy-crc-allowlist.nsh"

!ifndef OUTPUT_FILE
  !define OUTPUT_FILE "Titanyung-Task-Remove-Legacy-Electron.exe"
!endif

Name "Titanyung Task 旧版卸载恢复"
OutFile "${OUTPUT_FILE}"
RequestExecutionLevel admin
CRCCheck force
AutoCloseWindow true
Page instfiles
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
VIProductVersion "3.1.2.0"
VIAddVersionKey /LANG=2052 "ProductName" "Titanyung Task 旧版卸载恢复"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task Legacy Electron Uninstall Recovery"
VIAddVersionKey /LANG=2052 "FileVersion" "3.1.2.0"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

!define LEGACY_INSTALL_KEY "Software\af057fa8-e7cf-5e47-9de3-a5c930593724"

Var taskLegacyRepairResult
Var taskLegacyCrc0
Var taskLegacyCrc1
Var taskLegacyCrc2
Var taskLegacyCrc3
Var taskLegacyDirectory
Var taskLegacyPath
Var taskLegacyBackup

Function RequireMachineInstallLocation
  ReadRegStr $0 HKLM "${LEGACY_INSTALL_KEY}" "InstallLocation"
  ${If} $0 != "$taskLegacyDirectory"
    MessageBox MB_OK|MB_ICONSTOP "旧版的计算机安装记录与卸载器目录不匹配。请从 Windows 的已安装应用确认旧版路径。" /SD IDOK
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
  # Released r4–r6 use the exact CRC-valid r3 repair already in the allowlist.
  !insertmacro taskRepairKnownLegacy "$taskLegacyPath" "$APPDATA\Titanyung-Task-Repair"
  ${If} $taskLegacyRepairResult == "unknown"
    ${StdUtils.HashFile} $0 "SHA2-256" "$taskLegacyPath"
    MessageBox MB_OK|MB_ICONSTOP "无法识别此旧版卸载器。请提供下方的校验值。$\r$\nSHA-256 $0" /SD IDOK
    SetErrorLevel 3
    Quit
  ${EndIf}
  ${If} $taskLegacyRepairResult != "repaired"
  ${AndIf} $taskLegacyRepairResult != "already_repaired"
    MessageBox MB_OK|MB_ICONSTOP "旧版卸载器修复失败。请关闭安装或卸载窗口后重试。" /SD IDOK
    SetErrorLevel 4
    Quit
  ${EndIf}

  ${IfNot} ${Silent}
    Call RequireMachineInstallLocation
    ClearErrors
    Exec '"$taskLegacyPath" /allusers'
    ${If} ${Errors}
      MessageBox MB_OK|MB_ICONSTOP "无法启动旧版卸载器。请从 Windows 的已安装应用重试卸载。" /SD IDOK
      SetErrorLevel 6
      Quit
    ${EndIf}
  ${EndIf}
  SetErrorLevel 0
SectionEnd
