/*
  Rules for uploaded documents. Each needs in its meta section:
    description   shown to users
    severity      INFO, LOW, MEDIUM, HIGH or CRITICAL
    response      "block", or "flag" for signs that are often harmless

  They see the raw bytes. Content that the format compresses, as in DOCX, XLSX
  and most PDF files, is covered by the structure checks and by ClamAV instead.
*/

rule Embedded_Windows_Program
{
    meta:
        description = "A Windows program is contained in the file."
        severity = "CRITICAL"
        response = "block"
    strings:
        $dos = "This program cannot be run in DOS mode"
        $pe = { 50 45 00 00 (4C 01 | 64 86 | 64 AA) }
    condition:
        $dos and $pe
}

rule Embedded_Linux_Program
{
    meta:
        description = "A Linux program is contained in the file."
        severity = "CRITICAL"
        response = "block"
    strings:
        $elf = { 7F 45 4C 46 (01 | 02) (01 | 02) 01 }
    condition:
        $elf
}

rule Encoded_Windows_Program
{
    meta:
        description = "A Windows program is contained as base64 text."
        severity = "HIGH"
        response = "block"
    strings:
        $a = "TVqQAAMAAAAEAAAA"
        $b = "TVpQAAIAAAAEAA8A"
        $c = "TVoAAAAAAAAAAAAA"
    condition:
        any of them
}

rule Download_And_Run_Command
{
    meta:
        description = "Contains a command that downloads and runs a program."
        severity = "HIGH"
        response = "flag"
    strings:
        $shell = /powershell(\.exe)?\s{1,5}[^\r\n]{0,80}(-enc|-e |-w(indowstyle)? hidden|-nop)/ nocase
        $cradle = /(iex|invoke-expression)[^\r\n]{0,60}(downloadstring|invoke-webrequest|iwr )/ nocase
        $pipe = /(curl|wget)\s[^\r\n|]{1,200}\|\s{0,3}(ba|z)?sh\b/
        $tool = /(certutil|bitsadmin|mshta)(\.exe)?\s[^\r\n]{0,80}https?:\/\// nocase
    condition:
        any of them
}
