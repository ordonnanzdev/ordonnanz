; Non-elevated smoke test for the native pages. No files or services are installed.
; From the workspace root, create target/setup-check and run
; makensis -NOCD packaging/windows/test-setup.nsi
; Select the desktop shortcut and complete the wizard. Expect exit code 0.
Unicode true
RequestExecutionLevel user
Name "ordonnanz setup test"
OutFile "target/setup-check/test-setup.exe"
!define VERSION "test"
!define ARCH "test"
!include "MUI2.nsh"
!macro ORDONNANZ_FAIL message
  SetErrorLevel 3
  Quit
!macroend
Var LiveStage
Var OrdonnanzHelperOwner
!include "packaging/windows/setup.nsh"
Page custom SetupIntro SetupOptions
!insertmacro MUI_PAGE_INSTFILES
Page custom SetupComplete
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  StrCpy $SetupShortcut 0
  StrCpy $SetupMode 0
  StrCpy $SetupNotice "Interactive test. No files or services were installed."
FunctionEnd

Section
  InitPluginsDir
  StrCpy $INSTDIR "$PLUGINSDIR"
  StrCpy $OrdonnanzHelperOwner "synthetic"
  StrCpy $LiveStage ""
  File /oname=$PLUGINSDIR\setup-session.ps1 "packaging/windows/setup-session.ps1"
  !insertmacro SetupSession Inspect
  ${If} $0 != 0
    SetErrorLevel 4
    Quit
  ${EndIf}
  IfSilent shortcut_done
  ${If} $SetupShortcut != ${BST_CHECKED}
    SetErrorLevel 2
    Quit
  ${EndIf}
shortcut_done:
SectionEnd
