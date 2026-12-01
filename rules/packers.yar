rule BSCL_Suspicious_Defense_Tampering {
    meta:
        author = "BSCL Security"
        description = "Detects attempts to disable Windows Defender or inject exclusions"
        severity = "critical"
    strings:
        $excl = "Add-MpPreference" nocase
        $rt = "DisableRealtimeMonitoring" nocase
        $tamper = "Set-MpPreference" nocase
    condition:
        $excl or ($tamper and $rt)
}
