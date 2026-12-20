/*
   Mitgelieferte YARA-Regeln der Mail-Sandbox.

   Jede Regel trägt in `meta`:
     severity  info | low | medium | high | critical
     title     Überschrift der Warnung (deutsch)
     detail    Erklärung für Nicht-Fachleute

   Eigene Regeln: weitere *.yar-Dateien in das Verzeichnis legen, das über
   YARA_EXTRA_RULES eingebunden wird.
*/

rule EICAR_Testdatei
{
    meta:
        severity = "critical"
        title = "EICAR-Testvirus erkannt"
        detail = "Die harmlose Standard-Testdatei für Virenscanner. Sie beweist, dass die Erkennung funktioniert."
    strings:
        $eicar = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar in (0..256)
}

rule HTML_Smuggling
{
    meta:
        severity = "high"
        title = "HTML-Datei baut im Browser heimlich eine Datei zusammen (HTML-Smuggling)"
        detail = "Die Seite enthält kodierte Daten und Code, der daraus eine Datei erzeugt und zum Download anbietet – so werden Schadprogramme an Mail-Filtern vorbeigeschleust."
    strings:
        $blob1 = "new Blob(" nocase
        $blob2 = "msSaveOrOpenBlob" nocase
        $blob3 = "msSaveBlob" nocase
        $url = "createObjectURL" nocase
        $dl1 = ".download" nocase
        $dl2 = "download=" nocase
        $dec1 = "atob(" nocase
        $dec2 = "fromCharCode" nocase
        $dec3 = "Uint8Array" nocase
    condition:
        filesize < 30MB and any of ($blob*) and ($url or $blob2 or $blob3) and any of ($dl*) and any of ($dec*)
}

rule HTML_Zugangsdaten_Formular
{
    meta:
        severity = "high"
        title = "HTML-Anhang mit Passwort-Eingabefeld"
        detail = "Eine HTML-Datei als Anhang, die nach einem Passwort fragt, ist fast immer eine gefälschte Anmeldeseite."
    strings:
        $html = /<\s*(html|form|body)/ nocase
        $pw = /<\s*input[^>]{0,200}type\s*=\s*["']?password/ nocase
    condition:
        filesize < 10MB and $html and $pw
}

rule HTML_Verschleiertes_Skript
{
    meta:
        severity = "medium"
        title = "HTML-/Skript-Inhalt ist verschleiert"
        detail = "Der Code entpackt sich erst zur Laufzeit selbst. Das soll eine Prüfung des eigentlichen Inhalts verhindern."
    strings:
        $a = "document.write(unescape(" nocase
        $b = "eval(atob(" nocase
        $c = "eval(unescape(" nocase
        $d = "eval(String.fromCharCode(" nocase
        $e = "document.write(atob(" nocase
        $f = "eval(function(p,a,c,k,e," nocase
    condition:
        filesize < 30MB and any of them
}

rule PowerShell_Download_oder_Kodiert
{
    meta:
        severity = "high"
        title = "PowerShell-Befehl lädt Code nach oder ist kodiert"
        detail = "Enthält einen PowerShell-Aufruf mit verstecktem Fenster, kodiertem Befehl oder Download-und-Ausführen-Muster – typisch für Schadsoftware-Starter."
    strings:
        $ps = "powershell" nocase ascii wide
        $enc1 = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
        $hidden = /-w(indowstyle)?\s+h(idden)?/ nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadFile" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $dl5 = "Start-BitsTransfer" nocase ascii wide
        $iex1 = "IEX" ascii wide fullword
        $iex2 = "Invoke-Expression" nocase ascii wide
        $b64 = "FromBase64String" nocase ascii wide
    condition:
        filesize < 30MB and (
            ($ps and ($enc1 or ($hidden and any of ($dl*)))) or
            (any of ($dl*) and any of ($iex*)) or
            ($b64 and any of ($iex*))
        )
}

rule Skript_Dropper_WSH
{
    meta:
        severity = "high"
        title = "Skript lädt Dateien aus dem Internet und führt sie aus"
        detail = "Windows-Skript (JS/VBS/HTA) mit der typischen Kombination aus Netzwerkzugriff, Dateischreiben und Programmstart."
    strings:
        $shell1 = "WScript.Shell" nocase ascii wide
        $shell2 = "Shell.Application" nocase ascii wide
        $http1 = "MSXML2.XMLHTTP" nocase ascii wide
        $http2 = "Microsoft.XMLHTTP" nocase ascii wide
        $http3 = "WinHttp.WinHttpRequest" nocase ascii wide
        $http4 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $file1 = "ADODB.Stream" nocase ascii wide
        $file2 = "Scripting.FileSystemObject" nocase ascii wide
        $run1 = ".Run" nocase ascii wide
        $run2 = "ShellExecute" nocase ascii wide
        $run3 = ".Exec" nocase ascii wide
    condition:
        filesize < 30MB and any of ($shell*) and any of ($http*) and (any of ($file*) or any of ($run*))
}

rule LOLBin_Befehlszeile
{
    meta:
        severity = "high"
        title = "Enthält Befehl, der Windows-Bordmittel zum Nachladen missbraucht"
        detail = "Aufrufe wie mshta, regsvr32, rundll32, certutil oder bitsadmin mit Internetadresse sind ein bekanntes Angriffsmuster."
    strings:
        $a = /mshta(\.exe)?["']?\s+["']?(https?:|javascript:|vbscript:)/ nocase ascii wide
        $b = /regsvr32(\.exe)?\s[^\r\n]{0,80}\/i:\s*https?:/ nocase ascii wide
        $c = /certutil(\.exe)?\s[^\r\n]{0,80}-urlcache[^\r\n]{0,80}https?:/ nocase ascii wide
        $d = /bitsadmin(\.exe)?\s[^\r\n]{0,80}\/transfer[^\r\n]{0,120}https?:/ nocase ascii wide
        $e = /rundll32(\.exe)?\s[^\r\n]{0,80}javascript:/ nocase ascii wide
        $f = /curl(\.exe)?\s[^\r\n]{0,200}https?:[^\r\n]{0,200}\|\s*(cmd|powershell|sh|bash)/ nocase ascii wide
    condition:
        filesize < 30MB and any of them
}

rule LNK_startet_Befehlsinterpreter
{
    meta:
        severity = "critical"
        title = "Verknüpfung startet einen Befehlsinterpreter"
        detail = "Die Verknüpfungsdatei (.lnk) ruft cmd, PowerShell, mshta o. Ä. auf. Verknüpfungen als Mail-Anhang mit solchen Zielen sind Schadsoftware-Starter."
    strings:
        $c1 = "cmd.exe" nocase ascii wide
        $c2 = "powershell" nocase ascii wide
        $c3 = "mshta" nocase ascii wide
        $c4 = "wscript" nocase ascii wide
        $c5 = "cscript" nocase ascii wide
        $c6 = "rundll32" nocase ascii wide
        $c7 = "regsvr32" nocase ascii wide
        $c8 = "msiexec" nocase ascii wide
        $c9 = "certutil" nocase ascii wide
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and any of them
}

rule Eingebettetes_Windows_Programm
{
    meta:
        severity = "high"
        title = "Datei enthält ein verstecktes Windows-Programm"
        detail = "In einem Dokument, Bild oder Skript steckt ein vollständiges ausführbares Programm."
    strings:
        $dos = "This program cannot be run in DOS mode"
        $b64 = "TVqQAAMAAAAEAAAA"
        $b64_rev = "AAAAEAAAAMAAQqVT"
    condition:
        uint16(0) != 0x5A4D and filesize < 60MB and
        ((for any i in (1..#dos) : (uint16(@dos[i] - 0x4E) == 0x5A4D)) or $b64 or $b64_rev)
}

rule OneNote_mit_eingebettetem_Skript
{
    meta:
        severity = "critical"
        title = "OneNote-Dokument mit eingebettetem Skript oder Programm"
        detail = "OneNote-Dateien werden missbraucht, um hinter einem „Hier klicken“-Bild Skripte zu verstecken."
    strings:
        $fdso = { E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC }
        $s1 = "WScript.Shell" nocase ascii wide
        $s2 = "powershell" nocase ascii wide
        $s3 = "<HTA:APPLICATION" nocase ascii wide
        $s4 = "cmd /c" nocase ascii wide
        $s5 = "@echo off" nocase ascii wide
        $s6 = "This program cannot be run in DOS mode"
    condition:
        uint32(0) == 0x7B5C52E4 and $fdso and any of ($s*)
}

rule SVG_mit_Skript
{
    meta:
        severity = "high"
        title = "SVG-Grafik enthält ausführbaren Code"
        detail = "SVG-Dateien können JavaScript enthalten und werden so für Phishing-Weiterleitungen und Datei-Schmuggel benutzt. In einem Bild hat Code nichts zu suchen."
    strings:
        $svg = "<svg" nocase
        $s1 = "<script" nocase
        $s2 = /\son(load|click|error|mouseover)\s*=/ nocase
        $s3 = "<foreignObject" nocase
        $s4 = "javascript:" nocase
    condition:
        filesize < 10MB and $svg in (0..4096) and any of ($s*)
}

rule Internet_Verknuepfung_auf_Datei
{
    meta:
        severity = "high"
        title = "Internet-Verknüpfung zeigt auf eine Netzwerkfreigabe oder lokale Datei"
        detail = "Solche .url-Dateien starten Programme von fremden Servern oder verraten Windows-Anmeldedaten."
    strings:
        $hdr = "[InternetShortcut]" nocase
        $u1 = /URL\s*=\s*file:/ nocase
        $u2 = /URL\s*=\s*\\\\/ nocase
        $u3 = /IconFile\s*=\s*\\\\/ nocase
    condition:
        filesize < 1MB and $hdr and any of ($u*)
}
