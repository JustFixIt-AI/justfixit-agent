; JustFixIt NSIS Installer Hooks (Phase 1B Privileged Helper Service)
;
; When installed per-machine by an Administrator (and `justfixit-agent.exe` is
; bundled alongside the desktop app in `$INSTDIR`), stop any existing service
; before overwriting binaries on upgrade, then register/update and start the
; `JustFixItAgent` Windows service so certified Ed25519-signed system repairs
; execute over `\\.\pipe\justfixit-helper-system` with zero UAC prompts.
;
; Per-user installs (non-admin) skip service registration cleanly and fall back
; to Phase 1A one-shot UAC elevation without failing installation.

!include "LogicLib.nsh"

!macro NSIS_HOOK_PREINSTALL
  ; Stop an existing JustFixItAgent service before upgrade overwrites binaries.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop JustFixItAgent'
  Pop $0
  ; sc.exe stop returns asynchronously (0 = stop requested, 1061 = STOP_PENDING).
  ; Wait up to 15 seconds for JustFixItAgent to reach STOPPED and release file
  ; locks so in-place upgrades do not hit ERROR_SHARING_VIOLATION.
  ${If} $0 == 0
  ${OrIf} $0 == 1061
    ${For} $1 1 15
      nsExec::ExecToStack '"$SYSDIR\sc.exe" query JustFixItAgent'
      Pop $2 ; sc.exe exit code
      Pop $3 ; stdout
      ${If} $2 != 0
        ${Break}
      ${EndIf}
      StrLen $4 $3
      StrCpy $5 0
      StrCpy $6 0
      ${DoWhile} $5 < $4
        StrCpy $7 $3 7 $5
        ${If} $7 == "STOPPED"
          StrCpy $6 1
          ${Break}
        ${EndIf}
        IntOp $5 $5 + 1
      ${Loop}
      ${If} $6 == 1
        ${Break}
      ${EndIf}
      Sleep 1000
    ${Loop}
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} ${FileExists} "$INSTDIR\justfixit-agent.exe"
    nsExec::ExecToLog '"$INSTDIR\justfixit-agent.exe" --install-service'
    Pop $0
    ${If} $0 == 0
      nsExec::ExecToLog '"$SYSDIR\sc.exe" start JustFixItAgent'
      Pop $0
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} ${FileExists} "$INSTDIR\justfixit-agent.exe"
    nsExec::ExecToLog '"$INSTDIR\justfixit-agent.exe" --uninstall-service'
    Pop $0
  ${EndIf}
!macroend
