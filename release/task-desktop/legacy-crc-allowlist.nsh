; Generated from exact known legacy uninstaller hashes. Unknown files are never patched.
!macro taskRepairKnownLegacy FILE BACKUPDIR
  Push $R6
  Push $R7
  Push $R8
  Push $R9
  StrCpy $taskLegacyRepairResult "unknown"
  ${StdUtils.HashFile} $R6 "SHA2-512" "${FILE}"
  ${If} $R6 == "13c15634f554795e6da1e5aa3fd2275abc22eeae1b9f08bb4dbb614703ab4612fccedead7f195e62b10f2631e3c1735359443a4bd56587ce68b554272558fb06"
    StrCpy $R7 "8c6c057c078d68b98a0bffb8693d690d199672dc14f8a4fc9188479f67413627e769e44ba94505f4162d0fbadaa35c8b0cae343a2dea4ff25afec1176ff1d716"
    StrCpy $taskLegacyRepairResult "matched"
    StrCpy $taskLegacyCrc0 188
    StrCpy $taskLegacyCrc1 148
    StrCpy $taskLegacyCrc2 111
    StrCpy $taskLegacyCrc3 13
  ${ElseIf} $R6 == "2f9b7d8b2d51a57c0deec3a2f12fef4257e5899bfdc5d64948342ec60a27525395104ffbb7cdfa0bc23315a97f992ba0d28b3afe827c07751abb32bdcce041ed"
    StrCpy $R7 "2a114626f92ca43bc51f2447daa0d5aba0ddae5215d976c03bfd0dfa9bd4ee13411a0530f8a6f47e4f69e97c20405ac830d2d369d675d069884293741cbc4bd1"
    StrCpy $taskLegacyRepairResult "matched"
    StrCpy $taskLegacyCrc0 130
    StrCpy $taskLegacyCrc1 68
    StrCpy $taskLegacyCrc2 62
    StrCpy $taskLegacyCrc3 110
  ${ElseIf} $R6 == "9f233c2968e915da7192768720516340512419c85cebe47095df3acf9bb137f946daf689e71006fd7f808e531d44cbd79882a529e3a26ae38742097378a590c2"
    StrCpy $R7 "0601578513fb71811705a32f8e8f1be4d2a029ce87d227dd16b5e0d4bc50ec43622467ebd9abafb6793382d96173daad01e4e8b2fbc6c12aa6ded36bdc468288"
    StrCpy $taskLegacyRepairResult "matched"
    StrCpy $taskLegacyCrc0 26
    StrCpy $taskLegacyCrc1 112
    StrCpy $taskLegacyCrc2 255
    StrCpy $taskLegacyCrc3 140
  ${ElseIf} $R6 == "44d9dfac414d5cd57d0c55b28fa94b9b4b290032545cddbc87ceb9940b49e6024413fe2cdf0511dbf02fcaeed8ee90e7ca3b438e3c99c161a7578059325bc2ac"
    StrCpy $R7 "ce1a0c69122542be9bb98513debe8008502a38e2457679dca47670216f86327228cbccdbb9927101770b4a6d3418ddfed266d4b13ce47d15695b8439009411e8"
    StrCpy $taskLegacyRepairResult "matched"
    StrCpy $taskLegacyCrc0 86
    StrCpy $taskLegacyCrc1 67
    StrCpy $taskLegacyCrc2 71
    StrCpy $taskLegacyCrc3 3
  ${Else}
    ${If} $R6 == "8c6c057c078d68b98a0bffb8693d690d199672dc14f8a4fc9188479f67413627e769e44ba94505f4162d0fbadaa35c8b0cae343a2dea4ff25afec1176ff1d716"
      StrCpy $taskLegacyRepairResult "already_repaired"
    ${EndIf}
    ${If} $R6 == "2a114626f92ca43bc51f2447daa0d5aba0ddae5215d976c03bfd0dfa9bd4ee13411a0530f8a6f47e4f69e97c20405ac830d2d369d675d069884293741cbc4bd1"
      StrCpy $taskLegacyRepairResult "already_repaired"
    ${EndIf}
    ${If} $R6 == "0601578513fb71811705a32f8e8f1be4d2a029ce87d227dd16b5e0d4bc50ec43622467ebd9abafb6793382d96173daad01e4e8b2fbc6c12aa6ded36bdc468288"
      StrCpy $taskLegacyRepairResult "already_repaired"
    ${EndIf}
    ${If} $R6 == "ce1a0c69122542be9bb98513debe8008502a38e2457679dca47670216f86327228cbccdbb9927101770b4a6d3418ddfed266d4b13ce47d15695b8439009411e8"
      StrCpy $taskLegacyRepairResult "already_repaired"
    ${EndIf}
  ${EndIf}
  ${If} $taskLegacyRepairResult == "matched"
    StrCpy $taskLegacyBackup "${BACKUPDIR}\$R6.before-crc-repair"
    CreateDirectory "${BACKUPDIR}"
    IfFileExists "$taskLegacyBackup" task_legacy_verify_backup task_legacy_create_backup
    task_legacy_create_backup:
      ClearErrors
      CopyFiles /SILENT "${FILE}" "$taskLegacyBackup"
      IfErrors task_legacy_repair_failed
    task_legacy_verify_backup:
      ${StdUtils.HashFile} $R8 "SHA2-512" "$taskLegacyBackup"
      ${If} $R8 != $R6
        Goto task_legacy_repair_failed
      ${EndIf}
      ClearErrors
      FileOpen $R9 "${FILE}" a
      IfErrors task_legacy_repair_failed
      FileSeek $R9 -4 END
      FileWriteByte $R9 $taskLegacyCrc0
      FileWriteByte $R9 $taskLegacyCrc1
      FileWriteByte $R9 $taskLegacyCrc2
      FileWriteByte $R9 $taskLegacyCrc3
      FileClose $R9
      IfErrors task_legacy_repair_restore
      ${StdUtils.HashFile} $R8 "SHA2-512" "${FILE}"
      ${If} $R8 != $R7
        Goto task_legacy_repair_restore
      ${EndIf}
      StrCpy $taskLegacyRepairResult "repaired"
      Goto task_legacy_repair_done
    task_legacy_repair_restore:
      CopyFiles /SILENT "$taskLegacyBackup" "${FILE}"
    task_legacy_repair_failed:
      StrCpy $taskLegacyRepairResult "failed"
    task_legacy_repair_done:
  ${EndIf}
  Pop $R9
  Pop $R8
  Pop $R7
  Pop $R6
!macroend
