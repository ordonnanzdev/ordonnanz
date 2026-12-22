; Shared NSIS hooks for the ordonnanz Windows installer.
;
; Invariants: the installer registers only the owned helper service, the ordonnanz://
; protocol handler and the install directory entry in the machine PATH; uninstall removes
; only those owned entries. Lifecycle commands run hidden through nsExec and never show a
; terminal window. No certificate, personal identity or secret is embedded here.

!include "LogicLib.nsh"

!ifndef ORDONNANZ_WINDOWS_HOOKS
!define ORDONNANZ_WINDOWS_HOOKS

Var OrdonnanzHelperOwner

!macro ORDONNANZ_FAIL message
  DetailPrint "${message}"
  IfSilent +2 0
  MessageBox MB_OK|MB_ICONSTOP "${message}"
  Abort
!macroend

!macro ORDONNANZ_RESOLVE_HELPER_OWNER
  ; Keep the existing desktop owner even when an upgrade runs as LocalSystem.
  ; If there is no usable registered owner, use the installing user's token.
  nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command \
    "$$ErrorActionPreference='Stop'; \
    $$sidPattern='S-(?:1-5-21|1-12-1)(?:-[0-9]{1,10}){4}'; \
    $$service='HKLM:\SYSTEM\CurrentControlSet\Services\ordonnanz-helper'; \
    if (Test-Path -LiteralPath $$service) { \
      $$image=[string](Get-ItemProperty -LiteralPath $$service).ImagePath; \
      $$owner=[regex]::Match($$image,'(?:^|\s)--owner-sid\s+\x22?('+$$sidPattern+')(?:\x22|\s|$$)').Groups[1].Value \
    }; \
    if (-not $$owner) { $$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value }; \
    if ($$owner -notmatch ('^'+$$sidPattern+'$$')) { exit 1 }; \
    [Console]::Write($$owner)"`
  Pop $0
  Pop $OrdonnanzHelperOwner
  ${If} $0 != 0
  ${OrIf} $OrdonnanzHelperOwner == ""
    !insertmacro ORDONNANZ_FAIL "The Windows helper needs a desktop user. Sign in as the account that will use ordonnanz and run setup again."
  ${EndIf}
!macroend

!macro ORDONNANZ_STOP_BEFORE_INSTALL
  ; Manual and legacy setups must never terminate a live packet owner.
  nsExec::ExecToStack `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "if (Get-Process -Name ordonnanzd,ordonnanz-desktop,ordonnanz-session-* -ErrorAction SilentlyContinue) { exit 1 }; exit 0"`
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro ORDONNANZ_FAIL "Use Install and restart in ordonnanz to keep the VPN connected, or quit the desktop and core first."
  ${EndIf}
  ${If} ${FileExists} "$INSTDIR\ordonnanz-helper.exe"
    nsExec::ExecToStack '"$INSTDIR\ordonnanz-helper.exe" stop'
    Pop $0
    Pop $1
  ${EndIf}
!macroend

!macro ORDONNANZ_INSTALL_SERVICE
  ${IfNot} ${FileExists} "$INSTDIR\ordonnanz-helper.exe"
    !insertmacro ORDONNANZ_FAIL "The ordonnanz helper executable is missing from the installation directory."
  ${EndIf}
  ${IfNot} ${FileExists} "$INSTDIR\wintun.dll"
    !insertmacro ORDONNANZ_FAIL "The signed Wintun DLL is missing from the installation directory."
  ${EndIf}
  nsExec::ExecToStack '"$INSTDIR\ordonnanz-helper.exe" install --binary "$INSTDIR\ordonnanz-helper.exe" --wintun-dll "$INSTDIR\wintun.dll" --owner-sid "$OrdonnanzHelperOwner"'
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro ORDONNANZ_FAIL "ordonnanz could not register the Windows helper service (exit code $0): $1"
  ${EndIf}
  DetailPrint "Windows helper service installed and started"
!macroend

!macro ORDONNANZ_REGISTER_SHELL
  WriteRegStr HKLM "Software\Classes\ordonnanz" "" "URL:ordonnanz Protocol"
  WriteRegStr HKLM "Software\Classes\ordonnanz" "URL Protocol" ""
  WriteRegStr HKLM "Software\Classes\ordonnanz\DefaultIcon" "" "$INSTDIR\ordonnanz-desktop.exe,0"
  WriteRegStr HKLM "Software\Classes\ordonnanz\shell\open\command" "" '"$INSTDIR\ordonnanz-desktop.exe" "%1"'
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro ORDONNANZ_REGISTER_PATH
  ${IfNot} ${FileExists} "$INSTDIR\configure-path.ps1"
    !insertmacro ORDONNANZ_FAIL "The PATH integration script is missing from the installation directory."
  ${EndIf}
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$INSTDIR\configure-path.ps1" -InstallDir "$INSTDIR" -Action add'
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro ORDONNANZ_FAIL "ordonnanz could not add its CLI directory to the machine PATH (exit code $0): $1"
  ${EndIf}
  DetailPrint "Added the ordonnanz CLI directory to the machine PATH"
!macroend

!macro ORDONNANZ_UNINSTALL_SERVICE
  ${If} ${FileExists} "$INSTDIR\ordonnanz-helper.exe"
    nsExec::ExecToStack '"$INSTDIR\ordonnanz-helper.exe" repair'
    Pop $0
    Pop $1
    nsExec::ExecToStack '"$INSTDIR\ordonnanz-helper.exe" uninstall'
    Pop $0
    Pop $1
    ${If} $0 != 0
      DetailPrint "Windows helper service removal exited with code $0: $1"
      IfSilent +2 0
      MessageBox MB_OK|MB_ICONEXCLAMATION "The ordonnanz helper service could not be removed cleanly (exit code $0). Open Windows Services and remove the ordonnanz-helper service if it remains."
    ${EndIf}
  ${EndIf}
!macroend

!macro ORDONNANZ_UNREGISTER_SHELL
  ReadRegStr $0 HKLM "Software\Classes\ordonnanz\shell\open\command" ""
  StrCmp $0 '"$INSTDIR\ordonnanz-desktop.exe" "%1"' 0 +2
    DeleteRegKey HKLM "Software\Classes\ordonnanz"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro ORDONNANZ_UNREGISTER_PATH
  ${If} ${FileExists} "$INSTDIR\configure-path.ps1"
    nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$INSTDIR\configure-path.ps1" -InstallDir "$INSTDIR" -Action remove'
    Pop $0
    Pop $1
    ${If} $0 != 0
      DetailPrint "Removing the ordonnanz CLI directory from the machine PATH failed (exit code $0): $1"
    ${EndIf}
  ${EndIf}
!macroend

!endif

!macro NSIS_HOOK_PREINSTALL
  ${If} $INSTDIR != "$PROGRAMFILES64\ordonnanz"
    !insertmacro ORDONNANZ_FAIL "Install the machine service in the default Program Files directory."
  ${EndIf}
  !insertmacro ORDONNANZ_RESOLVE_HELPER_OWNER
  !insertmacro ORDONNANZ_STOP_BEFORE_INSTALL
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro ORDONNANZ_INSTALL_SERVICE
  !insertmacro ORDONNANZ_REGISTER_SHELL
  !insertmacro ORDONNANZ_REGISTER_PATH
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro ORDONNANZ_STOP_BEFORE_INSTALL
  !insertmacro ORDONNANZ_UNINSTALL_SERVICE
  !insertmacro ORDONNANZ_UNREGISTER_PATH
  !insertmacro ORDONNANZ_UNREGISTER_SHELL
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
!macroend
