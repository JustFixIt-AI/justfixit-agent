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
