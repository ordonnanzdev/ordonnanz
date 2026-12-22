; Native setup pages. The silent updater skips both pages and all shortcut choices.
!include "nsDialogs.nsh"
Var SetupShortcut
Var SetupCheck
Var SetupMode
Var SetupNotice

!macro SetupSession action
  nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\setup-session.ps1" -Action ${action} -InstallDir "$INSTDIR" -Owner "$OrdonnanzHelperOwner" -Stage "$LiveStage" -Version "${VERSION}"'
  Pop $0
  Pop $1
!macroend

!macro SetupText x y width height size weight color text
  ${NSD_CreateLabel} ${x} ${y} ${width} ${height} "${text}"
  Pop $1
  CreateFont $2 "Segoe UI" ${size} ${weight}
  SendMessage $1 ${WM_SETFONT} $2 1
  SetCtlColors $1 ${color} 10243A
!macroend

Function SetupIntro
  !insertmacro MUI_HEADER_TEXT "ordonnanz   /   Windows" "Version ${VERSION}    ·    ${ARCH}"
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    !insertmacro ORDONNANZ_FAIL "The setup window could not open."
  ${EndIf}
  SetCtlColors $0 FFFFFF 10243A
  !insertmacro SetupText 10u 7u 276u 19u 14 700 FFFFFF "Prepare this PC for ordonnanz"
  !insertmacro SetupText 10u 32u 25u 13u 9 700 66E4CA "01"
  !insertmacro SetupText 36u 32u 249u 14u 9 400 EAF1FA "Install the desktop app and local VPN core"
  !insertmacro SetupText 10u 51u 25u 13u 9 700 66E4CA "02"
  !insertmacro SetupText 36u 51u 249u 14u 9 400 EAF1FA "Register the network helper and Wintun"
  !insertmacro SetupText 10u 70u 25u 13u 9 700 66E4CA "03"
  !insertmacro SetupText 36u 70u 249u 14u 9 400 EAF1FA "Set up links, Start menu and command line"
  ${NSD_CreateCheckbox} 10u 93u 275u 14u "Add a desktop shortcut for all users"
  Pop $SetupCheck
  System::Call 'uxtheme::SetWindowTheme(p $SetupCheck, w "", w "")'
  SetCtlColors $SetupCheck 10243A EAF1FA
  ${NSD_SetState} $SetupCheck $SetupShortcut
  !insertmacro SetupText 10u 115u 278u 22u 8 400 B8CCDF "Save your edits. Setup restarts an idle app automatically and keeps an active VPN running."
  nsDialogs::Show
FunctionEnd

Function SetupOptions
  ${NSD_GetState} $SetupCheck $SetupShortcut
FunctionEnd

Function SetupComplete
  !insertmacro MUI_HEADER_TEXT "ordonnanz   /   Installed" "Your next steps"
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  SetCtlColors $0 FFFFFF 10243A
  !insertmacro SetupText 10u 12u 275u 22u 15 700 FFFFFF "Your desktop is ready"
  !insertmacro SetupText 10u 43u 277u 22u 10 600 66E4CA "ordonnanz for Windows"
  !insertmacro SetupText 10u 65u 272u 34u 9 400 EAF1FA "Use the recommended connection mode or review the options. Import a profile, then choose Connect."
  !insertmacro SetupText 10u 104u 276u 32u 9 400 B8CCDF "$SetupNotice"
  nsDialogs::Show
FunctionEnd
