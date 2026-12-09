Unicode true
!include "preview.nsh"

Name "${PREVIEW_NAME}"
OutFile "Titanyung-Task-Chrome-Preview-Setup.exe"
RequestExecutionLevel user
CRCCheck force
SetCompressor /SOLID lzma
InstallDir "$LOCALAPPDATA\Programs\${PREVIEW_DIR}"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
VIProductVersion "3.1.2.0"
VIAddVersionKey /LANG=2052 "ProductName" "${PREVIEW_NAME}"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task Chrome Preview Installer"
VIAddVersionKey /LANG=2052 "FileVersion" "3.1.2.0"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

Section
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\${PREVIEW_DIR}"
  ClearErrors
  SetOutPath "$INSTDIR"
  File "${PREVIEW_EXE}"
  File "preview.html"
  WriteUninstaller "$INSTDIR\${PREVIEW_UNINSTALLER}"
  IfErrors install_failed

  CreateDirectory "$SMPROGRAMS\${PREVIEW_DIR}"
  CreateShortCut "$DESKTOP\${PREVIEW_NAME}.lnk" "$INSTDIR\${PREVIEW_EXE}"
  CreateShortCut "$SMPROGRAMS\${PREVIEW_DIR}\${PREVIEW_NAME}.lnk" "$INSTDIR\${PREVIEW_EXE}"
  CreateShortCut "$SMPROGRAMS\${PREVIEW_DIR}\卸载 Chrome 预览.lnk" "$INSTDIR\${PREVIEW_UNINSTALLER}"

  WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DisplayName" "${PREVIEW_NAME}"
  WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DisplayVersion" "3.1.2"
  WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${PREVIEW_EXE},0"
  WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\${PREVIEW_UNINSTALLER}"'
  WriteRegStr HKCU "${PREVIEW_UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\${PREVIEW_UNINSTALLER}" /S'
  WriteRegDWORD HKCU "${PREVIEW_UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${PREVIEW_UNINSTALL_KEY}" "NoRepair" 1
  IfErrors install_failed
  SetErrorLevel 0
  Goto install_done

  install_failed:
    MessageBox MB_OK|MB_ICONSTOP "无法完成 Chrome 预览安装。请关闭预览启动器后重试。" /SD IDOK
    SetErrorLevel 1
    Abort
  install_done:
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\${PREVIEW_DIR}"
  SetOutPath "$TEMP"
  Delete "$DESKTOP\${PREVIEW_NAME}.lnk"
  Delete "$SMPROGRAMS\${PREVIEW_DIR}\${PREVIEW_NAME}.lnk"
  Delete "$SMPROGRAMS\${PREVIEW_DIR}\卸载 Chrome 预览.lnk"
  RMDir "$SMPROGRAMS\${PREVIEW_DIR}"
  Delete "$INSTDIR\${PREVIEW_EXE}"
  Delete "$INSTDIR\preview.html"
  Delete "$INSTDIR\${PREVIEW_UNINSTALLER}"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${PREVIEW_UNINSTALL_KEY}"
SectionEnd
