Unicode true

!define INFO_PROJECTNAME    "RecordReport"
!define INFO_COMPANYNAME    "Brackley Dev"
!define INFO_PRODUCTNAME    "RecordReport"
!ifndef INFO_PRODUCTVERSION
    !define INFO_PRODUCTVERSION "0.1.0"
!endif
!define INFO_COPYRIGHT      "Copyright (c) 2026 Jake Brackley"
!define PRODUCT_EXECUTABLE  "RecordReport.exe"
!define UNINST_KEY_NAME     "RecordReport"

# Current-user install only, with no admin UAC prompt.
!define WAILS_INSTALL_SCOPE     "user"
!define REQUEST_EXECUTION_LEVEL "user"

# Explain clearly if WebView2 is missing instead of bundling/downloading an online bootstrapper.
!define WAILS_SKIP_WEBVIEW2

!include "wails_tools.nsh"

# Windows version resources require four numbers.
VIProductVersion "${INFO_PRODUCTVERSION}.0"
VIFileVersion    "${INFO_PRODUCTVERSION}.0"

VIAddVersionKey "CompanyName"     "${INFO_COMPANYNAME}"
VIAddVersionKey "FileDescription" "${INFO_PRODUCTNAME} Installer"
VIAddVersionKey "ProductVersion"  "${INFO_PRODUCTVERSION}"
VIAddVersionKey "FileVersion"     "${INFO_PRODUCTVERSION}"
VIAddVersionKey "LegalCopyright"  "${INFO_COPYRIGHT}"
VIAddVersionKey "ProductName"     "${INFO_PRODUCTNAME}"

ManifestDPIAware true

!include "MUI.nsh"

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXECUTABLE}"
!define MUI_FINISHPAGE_RUN_TEXT "Open RecordReport"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Name "${INFO_PRODUCTNAME}"
OutFile "..\..\..\bin\${INFO_PROJECTNAME}-${INFO_PRODUCTVERSION}-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\${INFO_PRODUCTNAME}"
ShowInstDetails show

Function .onInit
    !insertmacro wails.checkArchitecture
FunctionEnd

Section
    !insertmacro wails.setShellContext

    # Check if Microsoft Edge WebView2 Runtime is installed (machine or per-user).
    SetRegView 64
    ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ${If} $0 == ""
        ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ${EndIf}
    ${If} $0 == ""
        DetailPrint "Microsoft Edge WebView2 Runtime was not detected."
        MessageBox MB_OK|MB_ICONEXCLAMATION "RecordReport needs the Microsoft Edge WebView2 Runtime, which is not installed on this PC.$\r$\n$\r$\nPlease install the Evergreen WebView2 Runtime from Microsoft (https://developer.microsoft.com/en-us/microsoft-edge/webview2/) or run:$\r$\nwinget install Microsoft.EdgeWebView2Runtime$\r$\n$\r$\nSetup will continue installing RecordReport, but it will not open until WebView2 is installed." /SD IDOK
    ${EndIf}

    StrCpy $INSTDIR "$LOCALAPPDATA\Programs\${INFO_PRODUCTNAME}"
    SetOutPath $INSTDIR

    # If the app is already running during an update, ask the user to close it first.
    ${If} ${FileExists} "$INSTDIR\${PRODUCT_EXECUTABLE}"
        ClearErrors
        FileOpen $1 "$INSTDIR\${PRODUCT_EXECUTABLE}" a
        ${If} ${Errors}
            MessageBox MB_OK|MB_ICONEXCLAMATION "Close ${INFO_PRODUCTNAME}, then run Setup again to update it." /SD IDOK
            Abort
        ${EndIf}
        FileClose $1
    ${EndIf}

    # Installing an update overwrites the program binary without touching %LOCALAPPDATA%\RecordReport.
    !insertmacro wails.files
    File "..\..\..\THIRD_PARTY_NOTICES.md"

    CreateShortcut "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}" "" "$INSTDIR\${PRODUCT_EXECUTABLE}" 0

    !insertmacro wails.writeUninstaller
    WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINST_KEY}" "NoModify" "1"
    WriteRegStr HKCU "${UNINST_KEY}" "NoRepair" "1"
SectionEnd

Section "uninstall"
    !insertmacro wails.setShellContext

    ClearErrors
    Delete "$INSTDIR\${PRODUCT_EXECUTABLE}"
    ${If} ${Errors}
        MessageBox MB_OK|MB_ICONEXCLAMATION "Close ${INFO_PRODUCTNAME}, then uninstall it again." /SD IDOK
        Abort
    ${EndIf}

    Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
    Delete "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk"

    !insertmacro wails.deleteUninstaller

    RMDir "$INSTDIR"

    DetailPrint "Your RecordReport database and backups were kept in: $LOCALAPPDATA\RecordReport"
    MessageBox MB_OK|MB_ICONINFORMATION "${INFO_PRODUCTNAME} has been uninstalled.$\r$\n$\r$\nYour database and backups were kept at:$\r$\n$LOCALAPPDATA\RecordReport" /SD IDOK
SectionEnd
