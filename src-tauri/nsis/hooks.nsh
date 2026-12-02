!macro NSIS_HOOK_PREINSTALL
  nsExec::ExecToStack 'sc.exe stop BSCLAntivirusService'
  Pop $0
  Pop $1
  Sleep 1200
  nsExec::ExecToStack 'taskkill /F /IM bscl-service.exe /T'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /IM bscl-antivirus.exe /T'
  Pop $0
  Pop $1
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ReadEnvStr $0 "ProgramData"
  StrCmp $0 "" 0 +2
  StrCpy $0 "C:\ProgramData"
  CreateDirectory "$0\BSCLAntivirus"
  nsExec::ExecToStack 'icacls.exe "$0\BSCLAntivirus" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"'
  Pop $1
  Pop $2

  nsExec::ExecToStack 'sc.exe query BSCLAntivirusService'
  Pop $1
  Pop $2
  StrCmp $1 "0" svc_exists svc_new
svc_exists:
  nsExec::ExecToStack 'sc.exe config BSCLAntivirusService binPath= "\"$INSTDIR\bscl-service.exe\"" start= auto obj= LocalSystem DisplayName= "BSCL Antivirus Protection Service"'
  Goto svc_done
svc_new:
  nsExec::ExecToStack 'sc.exe create BSCLAntivirusService binPath= "\"$INSTDIR\bscl-service.exe\"" start= auto obj= LocalSystem DisplayName= "BSCL Antivirus Protection Service"'
svc_done:
  Pop $1
  Pop $2

  nsExec::ExecToStack 'sc.exe description BSCLAntivirusService "Servicio protegido BSCL Antivirus (vigilancia, cuarentena AES-256 e integracion con Windows Defender)."'
  Pop $1
  Pop $2
  nsExec::ExecToStack 'sc.exe failure BSCLAntivirusService reset= 60 actions= restart/1000/restart/2000/restart/5000'
  Pop $1
  Pop $2
  nsExec::ExecToStack 'sc.exe start BSCLAntivirusService'
  Pop $1
  Pop $2
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToStack 'sc.exe stop BSCLAntivirusService'
  Pop $0
  Pop $1
  Sleep 1500
  nsExec::ExecToStack 'sc.exe delete BSCLAntivirusService'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /IM bscl-service.exe /T'
  Pop $0
  Pop $1
!macroend
