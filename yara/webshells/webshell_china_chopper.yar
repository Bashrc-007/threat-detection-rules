/*
   China Chopper webshell (PHP and ASPX variants)
   Adapted from the public FireEye / Mandiant China Chopper rule.
   Changes: fixed the "<?php" regex (the "?" was unescaped, which made "<" optional),
            added metadata and ATT&CK mapping.
*/
rule WEBSHELL_ChinaChopper_PHP_ASPX
{
    meta:
        author      = "Ahmeda Rusdan (Bashrc-007)"
        credit      = "Based on public FireEye/Mandiant China Chopper rule"
        description = "Detects China Chopper one-line webshells (PHP eval of POST data, ASPX JScript eval of Request.Item)"
        date        = "2022-10-07"
        modified    = "2026-12-20"
        mitre       = "T1505.003"
        status      = "stable"
    strings:
        $aspx_eval   = /%@\s*Page\s+Language=.Jscript.%><%eval\(Request\.Item\[.{0,100}unsafe/
        $php_eval    = /<\?php.\@eval\(\$_POST./
        $eval        = { 65 76 61 6C 28 }   // "eval("
        $req_item    = { 28 52 65 71 75 65 73 74 2E 49 74 65 6D 5B [1-36] 5D 29 29 2C 22 75 6E 73 61 66 65 22 29 }
        $streamwrite = { 49 4F 2E 53 74 72 65 61 6D 57 72 69 74 65 72 28 52 65 71 75 65 73 74 2E 46 6F 72 6D 5B [1-24] 5D }
        $write_form  = { 57 72 69 74 65 28 52 65 71 75 65 73 74 2E 46 6F 72 6D 5B [1-24] 5D }
    condition:
        filesize < 200KB and 2 of them
}
