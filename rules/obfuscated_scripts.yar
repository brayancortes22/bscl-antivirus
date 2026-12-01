rule BSCL_Obfuscated_Powershell_Dropper {
    meta:
        author = "BSCL Security"
        description = "Detects hidden PowerShell execution combined with Base64 or remote downloaders"
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc = "-EncodedCommand" nocase
        $hidden = "-WindowStyle Hidden" nocase
        $b64 = "FromBase64String" nocase
        $iex = "Invoke-Expression" nocase
        $dl = "Invoke-WebRequest" nocase
    condition:
        (filesize < 2 or uint16(0) != 0x5A4D) and $ps and (($enc and $hidden) or ($b64 and $iex) or ($hidden and $dl))
}
