; Match the application image exactly. The upstream directory-prefix query can
; include unrelated executables and its shell pipeline depends on local policy.
; nsProcess enumerates Windows processes natively and returns 603 when absent.
!include "nsProcess.nsh"

!macro customCheckAppRunning
  Push $R0

  task_check_app:
    ${nsProcess::FindProcess} "${APP_EXECUTABLE_FILENAME}" $R0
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
        MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(appCannotBeClosed)" /SD IDCANCEL IDRETRY task_check_app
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
