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

Function ${prefix}ClosePreviewWindows
  # Walk the top-level windows on this desktop. $5 is the verified process ID.
  StrCpy $6 0
  ${Do}
    System::Call 'user32::FindWindowExW(p 0, p r6, p 0, p 0)p.r6'
    ${If} $6 == 0
      ${ExitDo}
    ${EndIf}
    System::Call 'user32::GetWindowThreadProcessId(p r6, *i .r7)i.r8'
    ${If} $8 != 0
    ${AndIf} $7 == $5
      # The workbench can be hidden behind secondary windows but retains its caption style.
      System::Call 'user32::GetWindowLongW(p r6, i -16)i.r8'
      IntOp $8 $8 & 0x00C00000
      ${If} $8 = 0x00C00000
        System::Call 'user32::PostMessageW(p r6, i 0x0010, p 0, p 0)'
      ${EndIf}
    ${EndIf}
  ${Loop}
FunctionEnd

Function ${prefix}CloseInstalledPreview
  StrCpy $processState "closed"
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
    System::Call '*$1(i, i, i .r5, i, i, i, i, i, i, &w260 .r4)'
    ${If} $4 == "${APP_EXE}"
      # A same-named executable outside this install directory is unrelated.
      System::Call 'kernel32::OpenProcess(i 0x1000, i 0, i r5)p.r9'
      ${If} $9 != 0
        StrCpy $7 ${NSIS_MAX_STRLEN}
        System::Call 'kernel32::QueryFullProcessImageNameW(p r9, i 0, w .r4, *i r7)i.r8'
        ${If} $8 != 0
          GetFullPathName $4 "$4"
          ${If} $4 == "$R1"
            StrCpy $processState "running"
            Call ${prefix}ClosePreviewWindows
          ${EndIf}
        ${EndIf}
        System::Call 'kernel32::CloseHandle(p r9)'
      ${EndIf}
    ${EndIf}
    System::Call 'kernel32::Process32NextW(p r0, p r1)i.r2?e'
    Pop $3
  ${EndWhile}
  ${If} $3 != 18
    StrCpy $processState $3
  ${EndIf}

  System::Free $1
  System::Call 'kernel32::CloseHandle(p r0)'
FunctionEnd

Function ${prefix}WaitForPreviewExit
  GetFullPathName $R1 "$INSTDIR\${APP_EXE}"
  check_preview:
    StrCpy $R0 20
    ${Do}
      Call ${prefix}CloseInstalledPreview
      ${If} $processState != "running"
      ${OrIf} $R0 = 0
        ${ExitDo}
      ${EndIf}
      ${If} $R0 = 20
        DetailPrint "正在关闭任务管理系统窗口。"
      ${EndIf}
      IntOp $R0 $R0 - 1
      Sleep 500
    ${Loop}
    ${If} $processState == "running"
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "任务管理系统仍未退出。请关闭它的窗口，再点击重试。" /SD IDCANCEL IDRETRY check_preview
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
