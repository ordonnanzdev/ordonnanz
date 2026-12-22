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
  !define SOURCE_DIR "target/release"
!endif
!ifndef WINTUN_DLL
  !define WINTUN_DLL "${SOURCE_DIR}/wintun.dll"
!endif
!ifndef PATH_SCRIPT
  !define PATH_SCRIPT "packaging/windows/configure-path.ps1"
!endif
!ifndef LICENSE_FILE
  !define LICENSE_FILE "LICENSE"
!endif
!ifndef WINTUN_LICENSE_FILE
  !define WINTUN_LICENSE_FILE "packaging/windows/wintun-LICENSE.txt"
!endif
!ifndef ICON_FILE
  !define ICON_FILE "apps/ordonnanz-desktop/icons/icon.ico"
!endif
!ifndef OUTFILE
  !define OUTFILE "target/windows/ordonnanz-${VERSION}-${ARCH}-setup.exe"
!endif

!if "${ARCH}" != "x64"
  !if "${ARCH}" != "arm64"
    !error "ARCH must be x64 or arm64 (got ${ARCH})"
  !endif
!endif

!if /FileExists "${SOURCE_DIR}/ordonnanz-desktop.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}/ordonnanz-desktop.exe"
!endif
!if /FileExists "${SOURCE_DIR}/ordonnanz.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}/ordonnanz.exe"
!endif
!if /FileExists "${SOURCE_DIR}/ordonnanzd.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}/ordonnanzd.exe"
!endif
!if /FileExists "${SOURCE_DIR}/ordonnanz-helper.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}/ordonnanz-helper.exe"
!endif
!if /FileExists "${SOURCE_DIR}/ordonnanz-server.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}/ordonnanz-server.exe"
!endif
!if /FileExists "${SOURCE_DIR}/ordonnanz-mcp.exe"
!else
  !error "missing Windows payload: ${SOURCE_DIR}/ordonnanz-mcp.exe"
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
VIAddVersionKey "FileDescription" "ordonnanz VPN client installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 ordonnanz authors"

!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "apps/ordonnanz-desktop/windows/installer-hooks.nsh"

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Install ordonnanz"
!define MUI_WELCOMEPAGE_TEXT "This installs the ordonnanz desktop app, core executables, Windows helper service and signed Wintun driver.$\r$\n$\r$\nThe installer registers the helper service once; Windows asks for administrator approval. Uninstalling removes the service and the installed program files."

!insertmacro MUI_PAGE_WELCOME

!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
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

  !insertmacro ORDONNANZ_STOP_BEFORE_INSTALL

  SetOutPath "$INSTDIR"
  File "${SOURCE_DIR}/ordonnanz-desktop.exe"
  File "${SOURCE_DIR}/ordonnanz.exe"
  File "${SOURCE_DIR}/ordonnanzd.exe"
  File "${SOURCE_DIR}/ordonnanz-helper.exe"
  File "${SOURCE_DIR}/ordonnanz-server.exe"
  File "${SOURCE_DIR}/ordonnanz-mcp.exe"
  File "${WINTUN_DLL}"
  File "${PATH_SCRIPT}"
  File /oname=LICENSE.txt "${LICENSE_FILE}"
  File /oname=wintun-LICENSE.txt "${WINTUN_LICENSE_FILE}"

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
  Delete "$DESKTOP\ordonnanz.lnk"

  Delete "$INSTDIR\ordonnanz-desktop.exe"
  Delete "$INSTDIR\ordonnanz.exe"
  Delete "$INSTDIR\ordonnanzd.exe"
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
