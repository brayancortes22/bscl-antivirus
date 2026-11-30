rule BSCL_EICAR_Standard_Test {
    meta:
        author = "BSCL Security"
        description = "Standard harmless EICAR antivirus verification string"
        severity = "critical"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule BSCL_Infostealer_Browser_Discord_Exfil {
    meta:
        author = "BSCL Security"
        description = "Detects scripts/binaries targeting browser credentials and exfiltrating via webhooks"
        severity = "critical"
    strings:
        $chrome = "User Data\\Default\\Login Data" nocase
        $edge = "Microsoft\\Edge\\User Data" nocase
        $discord_ls = "discord\\Local Storage\\leveldb" nocase
        $webhook = "discord.com/api/webhooks/" nocase
        $telegram = "api.telegram.org/bot" nocase
        $dpapi = "CryptUnprotectData" nocase
    condition:
        ($chrome or $edge or $discord_ls or $dpapi) and ($webhook or $telegram)
}
