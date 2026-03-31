rule suspicious_c2_beacon {
    meta:
        author = "0xrev-test"
        description = "Detects C2 beacon patterns"
    strings:
        $c2 = "evil-c2.com" ascii
        $gate = "/gate.php" ascii
        $ua = "Mozilla/5.0" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of ($c2, $gate, $ua)
}

rule win_process_injection_strings {
    meta:
        author = "0xrev-test"
        description = "Strings indicating process injection"
    strings:
        $va = "VirtualAlloc" ascii
        $wpm = "WriteProcessMemory" ascii
        $crt = "CreateRemoteThread" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}
