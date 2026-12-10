/* Athena local YARA pack v1.0 — heuristic DFIR markers, not AV signatures of known families */
rule Athena_Suspicious_PE_UPX
{
    meta:
        athena_id = "yara-pe-upx"
        description = "UPX-packed PE markers"
        severity = "medium"
        confidence = "0.72"
        weight = "18"
        mitre = "T1027.002"
        category = "yara_packers"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of ($upx*)
}

rule Athena_Embedded_MZ_In_Script
{
    meta:
        athena_id = "yara-embedded-mz"
        description = "Embedded MZ header / DOS stub in text payload"
        severity = "high"
        confidence = "0.85"
        weight = "26"
        mitre = "T1027,T1204"
        category = "yara_payload"
    strings:
        $mz = "This program cannot be run in DOS mode" ascii
        $b64mz = "TVqQAAM" ascii
    condition:
        any of them
}

rule Athena_PowerShell_Reflection_Load
{
    meta:
        athena_id = "yara-ps-assembly-load"
        description = "PowerShell/.NET reflection assembly load markers"
        severity = "high"
        confidence = "0.8"
        weight = "24"
        mitre = "T1620,T1059.001"
        category = "yara_dotnet"
    strings:
        $a1 = "[Reflection.Assembly]::Load" nocase ascii
        $a2 = "Assembly.Load(" nocase ascii
        $a3 = "FromBase64String" nocase ascii
        $a4 = "System.Reflection.Emit" nocase ascii
    condition:
        2 of them
}

rule Athena_SQLi_Union_Select
{
    meta:
        athena_id = "yara-sqli-union"
        description = "UNION SELECT SQL injection marker in content"
        severity = "high"
        confidence = "0.88"
        weight = "28"
        mitre = "T1190"
        category = "yara_sqli"
    strings:
        $u = /union\s+(all\s+)?select/i
    condition:
        $u
}

rule Athena_Credential_Dump_Tools
{
    meta:
        athena_id = "yara-cred-dump"
        description = "Credential dumping tooling strings"
        severity = "critical"
        confidence = "0.9"
        weight = "34"
        mitre = "T1003.001"
        category = "yara_credaccess"
    strings:
        $m1 = "sekurlsa" nocase ascii
        $m2 = "mimikatz" nocase ascii
        $m3 = "lsass.exe" nocase ascii
        $m4 = "procdump" nocase ascii
    condition:
        2 of them
}
