Unicode true
!include LogicLib.nsh
!include x64.nsh

!ifndef DIAGNOSTIC_ASSEMBLY
  !error "Set DIAGNOSTIC_ASSEMBLY to the compiled TaskWebView2Preview.dll."
!endif

!ifndef OUTPUT_FILE
  !define OUTPUT_FILE "Titanyung-Task-TVB-Script-Check.exe"
!endif

Name "翡翠台脚本诊断"
OutFile "${OUTPUT_FILE}"
RequestExecutionLevel user
CRCCheck force
AutoCloseWindow true
Page instfiles
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
VIProductVersion "2.0.0.0"
VIAddVersionKey /LANG=2052 "ProductName" "翡翠台脚本诊断"
VIAddVersionKey /LANG=2052 "FileDescription" "Titanyung Task TVB Script Diagnostics"
VIAddVersionKey /LANG=2052 "FileVersion" "2.0.0.0"
VIAddVersionKey /LANG=2052 "LegalCopyright" "Titanyung"

!define APP_EXE "TaskWebView2Preview.exe"
!define APP_ASSEMBLY "TaskWebView2Preview.dll"

Var installDir
Var probeDir
Var probeExitCode

Section
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_OK|MB_ICONSTOP "此诊断需要 Windows x64。" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}

  StrCpy $installDir "$LOCALAPPDATA\Programs\Titanyung Task WebView2 Preview"
  ClearErrors
  GetDLLVersion "$installDir\${APP_EXE}" $0 $1
  ${If} ${Errors}
  ${OrIf} $0 <> 0x00030001
  ${OrIf} $1 <> 0x00070000
    MessageBox MB_OK|MB_ICONSTOP "此工具使用已安装的任务管理系统 3.1.7 运行环境。请先确认 Windows「已安装的应用」中的版本。" /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}

  DetailPrint "正在准备临时诊断环境。"
  InitPluginsDir
  StrCpy $probeDir "$PLUGINSDIR\client"
  ClearErrors
  SetOutPath "$probeDir"
  IfErrors stage_failed
  CopyFiles /SILENT /FILESONLY "$installDir\*.dll" "$probeDir"
  IfErrors stage_failed
  CopyFiles /SILENT /FILESONLY "$installDir\${APP_EXE}" "$probeDir"
  IfErrors stage_failed
  CopyFiles /SILENT /FILESONLY "$installDir\TaskWebView2Preview.deps.json" "$probeDir"
  IfErrors stage_failed
  CopyFiles /SILENT /FILESONLY "$installDir\TaskWebView2Preview.runtimeconfig.json" "$probeDir"
  IfErrors stage_failed
  File "/oname=${APP_ASSEMBLY}" "${DIAGNOSTIC_ASSEMBLY}"
  IfErrors stage_failed

  DetailPrint "正在启动翡翠台脚本诊断。"
  ExecWait '"$probeDir\${APP_EXE}"' $probeExitCode
  IfErrors launch_failed
  SetOutPath "$TEMP"
  SetErrorLevel $probeExitCode
  Goto done

stage_failed:
  MessageBox MB_OK|MB_ICONSTOP "无法准备临时诊断文件。请检查临时目录和磁盘空间。" /SD IDOK
  SetOutPath "$TEMP"
  SetErrorLevel 3
  Abort

launch_failed:
  MessageBox MB_OK|MB_ICONSTOP "无法启动诊断程序。" /SD IDOK
  SetOutPath "$TEMP"
  SetErrorLevel 4
  Abort

done:
SectionEnd
