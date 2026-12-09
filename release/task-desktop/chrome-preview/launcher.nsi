Unicode true
!include LogicLib.nsh
!include FileFunc.nsh
!include x64.nsh
!include "preview.nsh"

Name "${PREVIEW_NAME}"
OutFile "${PREVIEW_EXE}"
RequestExecutionLevel user
CRCCheck force
SilentInstall silent
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
VIProductVersion "3.1.2.0"
VIAddVersionKey /LANG=2052 "ProductName" "${PREVIEW_NAME}"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task Chrome Preview Launcher"
VIAddVersionKey /LANG=2052 "FileVersion" "3.1.2.0"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

!define CHROME_APP_PATH "Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"

Var chromePath
Var launchUrl
Var profilePath

Function checkChromePath
  StrCpy $0 "$chromePath" 1
  StrCpy $1 "$chromePath" 1 -1
  ${If} $0 == '$\"'
  ${AndIf} $1 == '$\"'
    StrCpy $chromePath "$chromePath" -1 1
  ${EndIf}
  StrCpy $0 "$chromePath" 2 1
  ${GetFileName} "$chromePath" $1
  ${If} $0 == ":\"
  ${AndIf} $1 == "chrome.exe"
    IfFileExists "$chromePath" valid
  ${EndIf}
  StrCpy $chromePath ""
  valid:
FunctionEnd

!macro TryChrome path
  StrCpy $chromePath "${path}"
  Call checkChromePath
  ${If} $chromePath != ""
    Return
  ${EndIf}
!macroend

Function findChrome
  SetRegView 32
  ReadRegStr $chromePath HKCU "${CHROME_APP_PATH}" ""
  !insertmacro TryChrome "$chromePath"
  ${If} ${RunningX64}
    SetRegView 64
    ReadRegStr $chromePath HKLM "${CHROME_APP_PATH}" ""
    !insertmacro TryChrome "$chromePath"
    SetRegView 32
  ${EndIf}
  ReadRegStr $chromePath HKLM "${CHROME_APP_PATH}" ""
  !insertmacro TryChrome "$chromePath"
  !insertmacro TryChrome "$LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
  ${If} ${RunningX64}
    !insertmacro TryChrome "$PROGRAMFILES64\Google\Chrome\Application\chrome.exe"
  ${EndIf}
  !insertmacro TryChrome "$PROGRAMFILES32\Google\Chrome\Application\chrome.exe"
FunctionEnd

Section
  SetShellVarContext current
  ${GetParameters} $0
  ${Switch} $0
    ${Case} ""
      IfFileExists "$EXEDIR\preview.html" 0 missing_preview
      StrCpy $1 ${NSIS_MAX_STRLEN}
      System::Call 'shlwapi::UrlCreateFromPathW(w "$EXEDIR\preview.html", w .r0, *i r1, i 0)i.r2'
      ${If} $2 != 0
      ${OrIf} $0 == ""
        Goto missing_preview
      ${EndIf}
      StrCpy $launchUrl "$0"
      ${Break}
    ${Case} "/workbench"
      StrCpy $launchUrl "${WORKBENCH_URL}"
      ${Break}
    ${Case} "/tvb"
      StrCpy $launchUrl "${TVB_URL}"
      ${Break}
    ${Default}
      MessageBox MB_OK|MB_ICONSTOP "预览启动参数无效。可使用 /workbench 或 /tvb。"
      SetErrorLevel 2
      Quit
  ${EndSwitch}

  Call findChrome
  ${If} $chromePath == ""
    MessageBox MB_OK|MB_ICONSTOP "找不到已安装的 Google Chrome。请先在 Windows 上安装 Chrome，然后重新打开预览。"
    SetErrorLevel 3
    Quit
  ${EndIf}

  StrCpy $profilePath "$LOCALAPPDATA\${PREVIEW_DIR}\ChromeProfile"
  ClearErrors
  CreateDirectory "$profilePath"
  IfErrors launch_failed
  Exec '"$chromePath" --no-first-run "--user-data-dir=$profilePath" "--app=$launchUrl"'
  IfErrors launch_failed
  SetErrorLevel 0
  Quit

  missing_preview:
    MessageBox MB_OK|MB_ICONSTOP "找不到预览页面或无法打开其路径。请重新安装 Chrome 预览。"
    SetErrorLevel 4
    Quit
  launch_failed:
    MessageBox MB_OK|MB_ICONSTOP "无法启动 Chrome 预览。请检查 Chrome 是否能正常启动，以及当前用户能否写入预览数据目录。"
    SetErrorLevel 5
SectionEnd
