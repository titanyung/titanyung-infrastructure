# Both setup and its generated uninstaller use the same maintenance checks.
!macro DefineMaintenance prefix
Function ${prefix}AcquireMaintenance
  System::Call 'kernel32::SetLastError(i 0)'
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\TitanyungTaskWebView2PreviewMaintenance")p.r0?e'
  Pop $1
  ${If} $0 == 0
    MessageBox MB_OK|MB_ICONSTOP "无法启动 WebView2 预览维护（Windows 错误 $1）。" /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  ${If} $1 = 183
    MessageBox MB_OK|MB_ICONEXCLAMATION "WebView2 预览已有安装或卸载正在进行。请等待完成。" /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  # The process holds the handle until it exits.
FunctionEnd

Function ${prefix}FindPreviewProcess
  System::Call 'kernel32::CreateToolhelp32Snapshot(i 2, i 0)i.r0?e'
  Pop $3
  ${If} $0 = -1
    StrCpy $processState $3
    Return
  ${EndIf}

  # NSIS uses an x86 installer stub. PROCESSENTRY32W is 556 bytes in it.
  System::Alloc 556
  Pop $1
  ${If} $1 == 0
    System::Call 'kernel32::CloseHandle(p r0)'
    StrCpy $processState 8
    Return
  ${EndIf}
  System::Call '*$1(i 556)'
  System::Call 'kernel32::Process32FirstW(p r0, p r1)i.r2?e'
  Pop $3
  ${While} $2 <> 0
    System::Call '*$1(i, i, i, i, i, i, i, i, i, &w260 .r4)'
    ${If} $4 == "${APP_EXE}"
      StrCpy $processState "running"
      Goto close_snapshot
    ${EndIf}
    System::Call 'kernel32::Process32NextW(p r0, p r1)i.r2?e'
    Pop $3
  ${EndWhile}
  ${If} $3 = 18
    StrCpy $processState "closed"
  ${Else}
    StrCpy $processState $3
  ${EndIf}

  close_snapshot:
    System::Free $1
    System::Call 'kernel32::CloseHandle(p r0)'
FunctionEnd

Function ${prefix}WaitForPreviewExit
  check_preview:
    Call ${prefix}FindPreviewProcess
    ${If} $processState == "running"
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "请关闭「任务管理系统 WebView2 预览」，再点击重试。" /SD IDCANCEL IDRETRY check_preview
      SetErrorLevel 3
      Abort
    ${EndIf}
    ${If} $processState != "closed"
      MessageBox MB_RETRYCANCEL|MB_ICONSTOP "无法检查 WebView2 预览进程（Windows 错误 $processState）。" /SD IDCANCEL IDRETRY check_preview
      SetErrorLevel 4
      Abort
    ${EndIf}
FunctionEnd
!macroend
