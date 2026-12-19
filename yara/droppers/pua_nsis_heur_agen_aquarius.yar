/*
   NSIS-packed installer flagged as Trojan.Heuristic.HEUR-AGEN.1135860 ("Aquarius")
   Sample file name: main_setup_x86x64.exe

   NOTE: sample-specific, legacy rule. Most strings come from the generic NSIS 3.06.1 stub
   and the remaining ones are short noise strings, so expect false positives on clean NSIS
   installers. Use it for retro-hunting the original sample cluster only, not as a production detection.
*/
rule PUA_NSIS_HEUR_AGEN_Aquarius
{
    meta:
        author      = "Ahmeda Rusdan (Bashrc-007)"
        description = "Sample-specific rule for an NSIS 3.06.1 installer flagged as HEUR-AGEN.1135860 (Aquarius)"
        date        = "2021-06-28"
        modified    = "2026-12-20"
        hash1       = "6a91a4affa1ec1e4e06492a200ed0365f21a2576f065852944fd7fb362ed1370"
        status      = "legacy / hunting-only"
    strings:
        $x1  = "<assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"*\" name=\"Nullsoft.NSIS.exehead\" type=\"win32\"/><description>Nu" ascii
        $x2  = "Nullsoft Install System v3.06.1</description>" ascii
        $s1  = "ExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo><compatibility xm" ascii
        $s2  = "t4|Z:\\" fullword ascii
        $s3  = "FE:\\:C" fullword ascii
        $s4  = "L:\"Y8u" fullword ascii
        $s5  = "-DX:\"2" fullword ascii
        $s6  = "tw2.kCY" fullword ascii
        $s7  = "n}RAT\"'P" fullword ascii
        $s8  = "]TsiRCn" fullword ascii
    condition:
        uint16(0) == 0x5a4d and filesize < 15000KB and 1 of ($x*) and 4 of ($s*)
}
