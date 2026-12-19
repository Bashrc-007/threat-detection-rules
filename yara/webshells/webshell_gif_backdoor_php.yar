/*
   PHP webshell hidden behind a GIF89a header (WebShell/GIF.Backdoor.GEN)
   Sample: MD5 2621ad896830c17b7bcc22571dedea77
           SHA256 c4fe321aafd36b629643a2361a2b16eab6a25485aef4bec8174dca6f0e7db1db
   The payload is a large base64 blob assigned to a PHP variable. Decoded, it is a
   Chinese-language file-manager webshell ("huoshan" password comment, dated 2013-06-15).

   v2 tightens the original rule: the old unbounded base64 regex matched almost any GIF.
   This version requires a PHP open tag near the header plus a base64 assignment that
   starts with a typical encoded-PHP prefix, or an explicit base64_decode call.
*/
rule WEBSHELL_GIF_Backdoor_PHP
{
    meta:
        author      = "Ahmeda Rusdan (Bashrc-007)"
        description = "Detects GIF89a-prefixed files that embed a PHP webshell with a large base64 payload"
        date        = "2021-07-19"
        modified    = "2026-12-20"
        hash1       = "c4fe321aafd36b629643a2361a2b16eab6a25485aef4bec8174dca6f0e7db1db"
        mitre       = "T1505.003, T1027"
        status      = "experimental"
    strings:
        $php    = "<?php" nocase
        $b64_1  = "=\"DQoNC"         // base64 of "\r\n\r\n" - payload in the original sample
        $b64_2  = "=\"PD9waH"        // base64 of "<?php"
        $b64_3  = "=\"ZXZhbC"        // base64 of "eval"
        $decode = "base64_decode(" nocase
    condition:
        uint32(0) == 0x38464947      // "GIF8"
        and filesize < 1024KB
        and $php in (0..512)
        and 1 of ($b64_*, $decode)
}
