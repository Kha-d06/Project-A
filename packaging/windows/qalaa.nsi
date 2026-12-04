; Qalaa for Windows: a per-user installer (no administrator rights).
;
; Built by apps/desktop/scripts/package-native.mjs nsis, from the staged folder only:
;   makensis /DVERSION=x.y.z /DSTAGE=<stage\qalaa> /DOUTFILE=<installer.exe> qalaa.nsi
;
; Installs into %LOCALAPPDATA%\Programs\Qalaa, then lets the background service
; register itself (Task Scheduler at logon, or the Run key) and the tray icon,
; qalaa:// links and notification identity (qalaa-daemon --startup / --integration).
; Upgrades stop the running programs, replace the files and register again
; (a changed folder is repaired). Uninstall removes every registration and the
; program files; your data in %APPDATA%\Qalaa Desktop stays unless you tick the
; box to remove it too.

Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !error "VERSION is required"
!endif
!ifndef STAGE
  !error "STAGE is required"
!endif
!ifndef OUTFILE
  !define OUTFILE "Qalaa-Setup.exe"
!endif

Name "Qalaa"
OutFile "${OUTFILE}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Qalaa"
InstallDirRegKey HKCU "Software\Qalaa" "InstallDir"
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Qalaa"
VIAddVersionKey "FileDescription" "Qalaa installer"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "Qalaa"
VIAddVersionKey "LegalCopyright" "Qalaa"
VIAddVersionKey "FileVersion" "${VERSION}"

!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Qalaa"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\qalaa-command.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_COMPONENTS
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Arabic"

; Stops the tray, the window and the service of this user before files are replaced or removed.
!macro StopQalaa
  nsExec::Exec '"$INSTDIR\qalaa-daemon.exe" --startup remove'
  nsExec::Exec 'taskkill /F /T /IM qalaa-tray.exe'
  nsExec::Exec 'taskkill /F /T /IM qalaa-command.exe'
  nsExec::Exec 'taskkill /F /T /IM qalaa-guardian-pet.exe'
  nsExec::Exec 'taskkill /F /T /IM qalaa-daemon.exe'
  Sleep 1000
!macroend

Section "Qalaa" SecMain
  SectionIn RO
  ${If} ${FileExists} "$INSTDIR\qalaa-daemon.exe"
    !insertmacro StopQalaa
  ${EndIf}
  SetOutPath "$INSTDIR"
  File "${STAGE}\qalaa-daemon.exe"
  File "${STAGE}\qalaa-command.exe"
  File "${STAGE}\qalaa-tray.exe"
  File "${STAGE}\qalaa-guardian-pet.exe"
  File "${STAGE}\qalaa-scan.exe"
  File "${STAGE}\qalaa-ipc-gate.exe"
  File "${STAGE}\qalaa-dns.exe"
  File "${STAGE}\qalaa.png"
  File "${STAGE}\files.json"
  WriteUninstaller "$INSTDIR\Uninstall Qalaa.exe"

  WriteRegStr HKCU "Software\Qalaa" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "Qalaa"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "Qalaa"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\qalaa-command.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall Qalaa.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall Qalaa.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  CreateShortCut "$SMPROGRAMS\Qalaa.lnk" "$INSTDIR\qalaa-command.exe"

  ; Start at login and now; the tray at login; qalaa:// links; notification identity.
  nsExec::ExecToLog '"$INSTDIR\qalaa-daemon.exe" --startup enable-now'
  nsExec::ExecToLog '"$INSTDIR\qalaa-daemon.exe" --integration install'
  ; The tray's first start would do the same; it was just done, so mark it.
  CreateDirectory "$APPDATA\Qalaa Desktop"
  FileOpen $0 "$APPDATA\Qalaa Desktop\first-run-done" w
  FileClose $0
  Exec '"$INSTDIR\qalaa-tray.exe"'
SectionEnd

; Unticked (/o) unless the person ticks it; a silent uninstall (/S) keeps the data.
Section /o "un.Also remove my Qalaa data (settings, history, quarantine)" SecData
  RMDir /r "$APPDATA\Qalaa Desktop"
SectionEnd

Section "un.Qalaa" SecUnMain
  SectionIn RO
  !insertmacro StopQalaa
  nsExec::Exec '"$INSTDIR\qalaa-daemon.exe" --integration remove'
  Delete "$INSTDIR\qalaa-daemon.exe"
  Delete "$INSTDIR\qalaa-command.exe"
  Delete "$INSTDIR\qalaa-tray.exe"
  Delete "$INSTDIR\qalaa-guardian-pet.exe"
  Delete "$INSTDIR\qalaa-scan.exe"
  Delete "$INSTDIR\qalaa-ipc-gate.exe"
  Delete "$INSTDIR\qalaa-dns.exe"
  Delete "$INSTDIR\qalaa.png"
  Delete "$INSTDIR\files.json"
  Delete "$INSTDIR\Uninstall Qalaa.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Qalaa.lnk"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\Qalaa"
SectionEnd
