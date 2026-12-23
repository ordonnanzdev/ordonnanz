; ordonnanz Windows NSIS installer.
;
; Builds a per-machine installer that bundles the desktop host, all five core executables
; and the verified signed Wintun DLL. The installer refuses unsupported Windows builds and
; mismatched architectures before making changes, registers the helper service and the
; ordonnanz:// protocol handler, adds the CLI directory to the machine PATH, and removes
; only its owned files, service, protocol handler and PATH entry on uninstall.

Unicode true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef ARCH
  !define ARCH "x64"
!endif
!ifndef SOURCE_DIR
  !define SOURCE_DIR "target\release"
!endif
!ifndef WINTUN_DLL
  !define WINTUN_DLL "${SOURCE_DIR}\wintun.dll"
!endif
!ifndef PATH_SCRIPT
  !define PATH_SCRIPT "packaging\windows\configure-path.ps1"
!endif
!ifndef LICENSE_FILE
  !define LICENSE_FILE "LICENSE"
!endif
!ifndef WINTUN_LICENSE_FILE
  !define WINTUN_LICENSE_FILE "packaging\windows\wintun-LICENSE.txt"
!endif
!ifndef ICON_FILE
  !define ICON_FILE "apps\ordonnanz-desktop\icons\icon.ico"
!endif
!ifndef OUTFILE
  !define OUTFILE "target\windows\ordonnanz-${VERSION}-${ARCH}-setup.exe"
!endif

!if "${ARCH}" != "x64"
  !if "${ARCH}" != "arm64"
    !error "ARCH must be x64 or arm64 (got ${ARCH})"
  !endif
!endif

!if /FileExists "${SOURCE_DIR}\ordonnanz-desktop.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}\ordonnanz-desktop.exe"
!endif
!if /FileExists "${SOURCE_DIR}\ordonnanz.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}\ordonnanz.exe"
!endif
!if /FileExists "${SOURCE_DIR}\ordonnanzd.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}\ordonnanzd.exe"
!endif
!if /FileExists "${SOURCE_DIR}\ordonnanz-helper.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}\ordonnanz-helper.exe"
!endif
!if /FileExists "${SOURCE_DIR}\ordonnanz-server.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}\ordonnanz-server.exe"
!endif
!if /FileExists "${SOURCE_DIR}\ordonnanz-mcp.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}\ordonnanz-mcp.exe"
!endif
!if /FileExists "${WINTUN_DLL}"
!else
  !error "missing Windows Wintun DLL: ${WINTUN_DLL}"
!endif
!if /FileExists "${PATH_SCRIPT}"
!else
  !error "missing PATH integration script: ${PATH_SCRIPT}"
!endif
!if /FileExists "${LICENSE_FILE}"
!else
  !error "missing license file: ${LICENSE_FILE}"
!endif
!if /FileExists "${WINTUN_LICENSE_FILE}"
!else
  !error "missing Wintun license file: ${WINTUN_LICENSE_FILE}"
!endif
!if /FileExists "${ICON_FILE}"
!else
  !error "missing installer icon: ${ICON_FILE}"
!endif

!define APP_NAME "ordonnanz"
!define APP_PUBLISHER "ordonnanz authors"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ordonnanz"
!define INSTALL_KEY "Software\Ordonnanz"

Name "${APP_NAME}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\Ordonnanz"


VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "ordonnanz VPN client installer (Live Update 1)"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 ordonnanz authors"

!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"
Var LiveStage
Var LiveArgs
!include "apps\ordonnanz-desktop\windows\installer-hooks.nsh"

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_ABORTWARNING
!include "packaging\windows\setup.nsh"
BrandingText "ordonnanz   /   ${VERSION}"
Page custom SetupIntro SetupOptions
!insertmacro MUI_PAGE_INSTFILES
Page custom SetupComplete

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  StrCpy $SetupShortcut 0
  SetRegView 64
  ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion" "CurrentBuildNumber"
  ${If} $0 == ""
    Goto unsupported_windows
  ${EndIf}
  IntCmpU $0 17763 0 unsupported_windows 0

!if "${ARCH}" == "arm64"
  ${IfNot} ${IsNativeARM64}
    Goto mismatched_architecture
  ${EndIf}
!else
  ${IfNot} ${IsNativeAMD64}
    Goto mismatched_architecture
  ${EndIf}
!endif
  Return

unsupported_windows:
  IfSilent +2 0
  MessageBox MB_OK|MB_ICONSTOP "ordonnanz requires Windows 10 version 1809 (build 17763) or later. This Windows version is not supported; nothing was installed or changed."
  Abort

mismatched_architecture:
  IfSilent +2 0
  MessageBox MB_OK|MB_ICONSTOP "This ordonnanz installer is for ${ARCH} Windows, which does not match this PC's processor architecture. Nothing was installed or changed."
  Abort
FunctionEnd

Section "ordonnanz" SecMain
  SectionIn RO
  StrCpy $INSTDIR "$PROGRAMFILES64\Ordonnanz"
  SetShellVarContext all
  SetRegView 64

  !insertmacro ORDONNANZ_RESOLVE_HELPER_OWNER
  ${GetParameters} $LiveArgs
  InitPluginsDir
  File /oname=$PLUGINSDIR\setup-session.ps1 "packaging\windows\setup-session.ps1"
  StrCpy $SetupMode 0
  StrCpy $LiveStage ""
  StrCpy $SetupNotice "The helper is installed. Open ordonnanz from Start when you are ready."
  ${If} $LiveArgs != "/S /LIVE"
  ${AndIfNot} ${Silent}
  ${AndIf} ${FileExists} "$INSTDIR\ordonnanz-desktop.exe"
    DetailPrint "Checking the running desktop and VPN..."
    !insertmacro SetupSession Inspect
    StrCpy $SetupMode $0
    ${If} $SetupMode != 0
    ${AndIf} $SetupMode != 10
    ${AndIf} $SetupMode != 11
    ${AndIf} $SetupMode != 13
      !insertmacro ORDONNANZ_FAIL "Setup could not verify the current session. Sign in as the ordonnanz user, wait for connection changes to finish and retry."
    ${EndIf}
  ${EndIf}
  ${If} $LiveArgs == "/S /LIVE"
  ${OrIf} $SetupMode == 11
  ${OrIf} $SetupMode == 13
    ; Only replace files in the fixed machine installation. Keep the existing
    ; helper service, owner, Wintun session and parent process running.
    IfFileExists "$INSTDIR\ordonnanzd.exe" +2 0
    Abort
    GetTempFileName $LiveStage "$INSTDIR"
    IfErrors live_failed
    Delete "$LiveStage"
    CreateDirectory "$LiveStage"
    IfErrors live_failed
    SetOutPath "$LiveStage"
  ${Else}
    !insertmacro ORDONNANZ_STOP_BEFORE_INSTALL
    SetOutPath "$INSTDIR"
  ${EndIf}
  File "${SOURCE_DIR}\ordonnanz-desktop.exe"
  File "${SOURCE_DIR}\ordonnanz.exe"
  File "${SOURCE_DIR}\ordonnanzd.exe"
  File "${SOURCE_DIR}\ordonnanz-helper.exe"
  File "${SOURCE_DIR}\ordonnanz-server.exe"
  File "${SOURCE_DIR}\ordonnanz-mcp.exe"
  File "${WINTUN_DLL}"
  File "${PATH_SCRIPT}"
  File /oname=LICENSE.txt "${LICENSE_FILE}"
  File /oname=wintun-LICENSE.txt "${WINTUN_LICENSE_FILE}"
  !insertmacro SetupSession Publish
  ${If} $0 != 0
    !insertmacro ORDONNANZ_FAIL "The tunnel session image could not be verified. Setup stopped."
  ${EndIf}

  ${If} $LiveArgs == "/S /LIVE"
  ${OrIf} $SetupMode == 11
  ${OrIf} $SetupMode == 13
    SetOutPath "$INSTDIR"
    InitPluginsDir
    File /oname=$PLUGINSDIR\live-swap.ps1 "packaging\windows\live-swap.ps1"
    ${If} $SetupMode == 11
    ${OrIf} $SetupMode == 13
      !insertmacro SetupSession Upgrade
      ${If} $0 == 12
        StrCpy $SetupNotice "Files updated. The legacy session stays connected until its next restart."
        StrCpy $0 0
      ${ElseIf} $0 == 14
        StrCpy $SetupNotice "Setup restarted ordonnanz with the updated files."
        StrCpy $0 0
      ${ElseIf} $0 == 15
        StrCpy $SetupNotice "Setup restarted ordonnanz and retried the same VPN profile."
        StrCpy $0 0
      ${ElseIf} $0 == 16
        StrCpy $SetupNotice "Setup installed the update. Open ordonnanz and check the connection to reconnect."
        StrCpy $0 0
      ${Else}
        StrCpy $SetupNotice "New connections use the updated core. Existing connections finish on their original core."
      ${EndIf}
    ${Else}
    nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\live-swap.ps1" -Stage "$LiveStage" -InstallDir "$INSTDIR"'
    Pop $0
    Pop $1
    ${EndIf}
    ${If} $0 != 0
      Goto live_failed
    ${EndIf}
    ; Locked previous images drain in place. Delete only these staged files on reboot.
    Delete /REBOOTOK "$LiveStage\*.*"
    RMDir /REBOOTOK "$LiveStage"
    WriteRegStr HKLM "${INSTALL_KEY}" "Version" "${VERSION}"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
    ${If} $SetupMode == 11
    ${OrIf} $SetupMode == 13
      Goto setup_shortcut
    ${EndIf}
    Goto install_done
live_failed:
    !insertmacro ORDONNANZ_FAIL "The update could not finish. Check the connection and installed version before retrying."
  ${EndIf}
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\Ordonnanz"
  CreateShortCut "$SMPROGRAMS\Ordonnanz\ordonnanz.lnk" "$INSTDIR\ordonnanz-desktop.exe" "" "$INSTDIR\ordonnanz-desktop.exe" 0

  WriteRegStr HKLM "${INSTALL_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${INSTALL_KEY}" "Version" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\ordonnanz-desktop.exe,0"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1

  !insertmacro ORDONNANZ_INSTALL_SERVICE
  !insertmacro ORDONNANZ_REGISTER_SHELL
  !insertmacro ORDONNANZ_REGISTER_PATH
  nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "(Get-Service -Name ordonnanz-helper -ErrorAction Stop).WaitForStatus('Running',[TimeSpan]::FromSeconds(10))"`
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro ORDONNANZ_FAIL "The network helper did not start. Run setup again to repair the service."
  ${EndIf}
setup_shortcut:
  ${If} $SetupShortcut == ${BST_CHECKED}
    IfFileExists "$DESKTOP\ordonnanz.lnk" install_done
    ClearErrors
    CreateShortCut "$DESKTOP\ordonnanz.lnk" "$INSTDIR\ordonnanz-desktop.exe" "" "$INSTDIR\ordonnanz-desktop.exe" 0
    ${IfNot} ${Errors}
      WriteRegDWORD HKLM "${INSTALL_KEY}" "DesktopShortcut" 1
    ${EndIf}
  ${EndIf}
install_done:
  !insertmacro SetupSession Prune
  ${If} $0 != 0
    DetailPrint "Unused session files will be checked again on the next upgrade."
  ${EndIf}
  ${If} $SetupMode == 10
    StrCpy $SetupNotice "Setup restarted ordonnanz with the updated files."
  ${EndIf}
  ${If} $SetupMode == 10
  ${OrIf} $SetupMode == 11
  ${OrIf} $SetupMode == 13
    !insertmacro SetupSession Reopen
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONEXCLAMATION "Installation finished. Open ordonnanz from Start to resume."
      StrCpy $SetupNotice "Open ordonnanz from Start to resume."
    ${EndIf}
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64

  !insertmacro ORDONNANZ_STOP_BEFORE_INSTALL
  !insertmacro ORDONNANZ_UNINSTALL_SERVICE
  !insertmacro ORDONNANZ_UNREGISTER_PATH
  !insertmacro ORDONNANZ_UNREGISTER_SHELL

  Delete "$SMPROGRAMS\Ordonnanz\ordonnanz.lnk"
  RMDir "$SMPROGRAMS\Ordonnanz"
  ReadRegDWORD $0 HKLM "${INSTALL_KEY}" "DesktopShortcut"
  ${If} $0 == 1
    Delete "$DESKTOP\ordonnanz.lnk"
  ${EndIf}

  Delete "$INSTDIR\ordonnanz-desktop.exe"
  Delete "$INSTDIR\ordonnanz.exe"
  Delete "$INSTDIR\ordonnanzd.exe"
  Delete /REBOOTOK "$INSTDIR\ordonnanz-session-*.exe"
  Delete "$INSTDIR\ordonnanz-helper.exe"
  Delete "$INSTDIR\ordonnanz-server.exe"
  Delete "$INSTDIR\ordonnanz-mcp.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\configure-path.ps1"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\wintun-LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINSTALL_KEY}"
  DeleteRegKey HKLM "${INSTALL_KEY}"
SectionEnd
