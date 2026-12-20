# Mail-Sandbox

Web-Tool, mit dem sich verdächtige E-Mails und Anhänge **gefahrlos ansehen und
automatisch prüfen** lassen. Die Datei wird in einer abgeschotteten Umgebung
ohne Internetzugang zerlegt, von Virenscanner und Erkennungsregeln geprüft und
nur als entschärfte Darstellung im Browser gezeigt. Bei Viren, Phishing-Merkmalen
oder getarnten Dateien gibt es eine deutliche Warnung mit Begründung.

```
┌─────────┐   ┌──────────┐   ┌────────────────────┐   ┌──────────┐      ┌────────────────┐
│ Browser │──►│ Gateway  │──►│ Analyzer           │──►│ ClamAV   │      │ ClamAV-Updater │──► Internet
│         │   │ Web-UI,  │   │ zerlegt, scannt,   │   │ Viren-   │      │ (nur           │    (Signaturen)
│         │   │ Berichte │   │ rendert zu Bildern │   │ scanner  │      │  Signaturen)   │
└─────────┘   └──────────┘   └────────────────────┘   └────┬─────┘      └───────┬────────┘
                             └── internes Netz, KEIN Internet ──┘               │
                                                           └── Signatur-Volume ─┘
```

## Schnellstart

Voraussetzung: Docker mit Compose, rund 4 GB freier Arbeitsspeicher (ClamAV).

```bash
docker compose up -d --build
```

Danach <http://localhost:8080> öffnen. Beim ersten Start dauert es etwa eine
Minute, bis der Virenscanner seine Signaturen geladen hat; die Oberfläche zeigt
oben rechts an, ob Virenscanner, Regeln und Isolation aktiv sind.

**So kommt eine Mail hinein:** Nachricht als Datei speichern und in das Feld
ziehen.

| Programm | Weg |
|----------|-----|
| Outlook (klassisch) | Nachricht per Drag & Drop auf den Desktop ziehen → `.msg` |
| Outlook (neu) / Outlook im Web | `…` → *Speichern unter* / *Herunterladen* → `.eml` |
| Thunderbird | Rechtsklick → *Speichern als…* → `.eml` |
| Apple Mail | *Ablage → Sichern unter…* → Format „Rohdaten der E-Mail“ |
| Gmail | `⋮` → *Nachricht herunterladen* → `.eml` |

Einzelne Anhänge (PDF, Office, ZIP, …) lassen sich genauso direkt prüfen.
Wichtig: verdächtige Anhänge vorher **nicht** öffnen – nur speichern.

## Was geprüft wird

| Bereich | Prüfungen |
|---------|-----------|
| **Virenscan** | ClamAV mit täglich aktualisierten Signaturen – für die Mail und jede einzeln ausgepackte Datei |
| **Erkennungsregeln (YARA)** | HTML-Smuggling, Passwort-Formulare in HTML-Anhängen, PowerShell-/Skript-Dropper, missbrauchte Windows-Bordmittel, LNK-Starter, in Dokumenten versteckte Programme, OneNote- und SVG-Tricks |
| **Getarnte Dateien** | echter Dateityp vs. Dateiendung, doppelte Endungen (`Rechnung.pdf.exe`), unsichtbare Richtungs-Steuerzeichen, ausführbare Anhänge, ISO/VHD-Abbilder |
| **Office** | VBA-Makros (inkl. Auto-Start- und Dropper-Erkennung), DDE-Befehle, nachgeladene Vorlagen (Template Injection), eingebettete Objekte, RTF-Exploit-Objekte, verschlüsselte Dokumente |
| **PDF** | JavaScript, automatische Aktionen, Launch-Aktionen, eingebettete Dateien, verschleierte Schlüsselwörter – auch in komprimierten Objekt-Streams |
| **Archive** | rekursives Entpacken (ZIP, TAR, GZIP) mit Limits, verschlüsselte Archive, Zip-Bomben, übertiefe Verschachtelung |
| **Absender** | SPF/DKIM/DMARC-Ergebnis des empfangenden Servers, gefälschter Anzeigename, abweichende Antwortadresse |
| **Links** | Linktext ≠ Ziel, IP-Adressen, `@`-Trick, Sonderzeichen-Domains, gefährliche Protokolle, Kurzlinks, direkte Programm-Downloads |
| **Mail-Inhalt** | Passwort-Formulare, Skripte, automatische Weiterleitungen, Tracking-Bilder, Passwort für verschlüsselten Anhang im Text |

### Bewertung

| Stufe | Bedeutung | Regel |
|-------|-----------|-------|
| 🔴 **Gefährlich** | eindeutiger Hinweis auf Schadsoftware oder Betrug | mindestens ein kritischer Befund |
| 🟠 **Verdächtig** | deutliche Warnzeichen | ein hoher oder mehrere mittlere Befunde |
| 🟡 **Hinweise beachten** | Auffälligkeit oder unvollständige Prüfung | ein mittlerer Befund, Virenscanner nicht verfügbar, Limit erreicht |
| 🟢 **Keine Bedrohung gefunden** | nichts Auffälliges | sonst |

Jeder Befund nennt die betroffene Datei, eine Erklärung in Klartext und den
Beleg. Zwei Grundsätze gelten durchgehend:

- **Ungeprüftes ist nie „sauber“.** Was nicht entpackt oder gelesen werden
  konnte (zu viele oder zu große Archiv-Einträge, exotische Packverfahren,
  Verschlüsselung, Scanner-Fehler), wird gemeldet und macht das Ergebnis
  unvollständig. Bricht eine Analyse ab, gilt die Datei als verdächtig.
- **Eine Datei wird nicht nur auf eine Art gelesen.** Geprüft wird, was der
  Inhalt tatsächlich ist, was die Dateiendung behauptet und was zusätzlich
  darin steckt (z. B. ein an ein Bild angehängtes Archiv) – der Absender kann
  die Prüfung nicht durch einen geschickt gewählten Dateianfang umlenken.

## Wie die Sandbox funktioniert

1. **Das Gateway öffnet nichts.** Es nimmt die Datei entgegen, legt sie in
   Quarantäne, reicht sie weiter und speichert den Bericht. Das Original wird
   nach der Analyse gelöscht.
2. **Der Analyzer hat kein Netzwerk.** Er hängt ausschließlich an einem internen
   Docker-Netz ohne Route nach außen, läuft ohne Root-Rechte, ohne Linux-
   Capabilities, mit schreibgeschütztem Dateisystem und Speicher-/Prozesslimits.
   Selbst wenn eine präparierte Datei einen Parser übernimmt, kann sie nichts
   nachladen und nichts nach außen melden.
3. **Jede Datei bekommt einen eigenen Prozess** mit CPU-, Speicher- und
   Zeitlimit und einem Wegwerf-Arbeitsverzeichnis.
4. **Im Browser landen nur Pixel und Text.** PDF- und Office-Dokumente werden im
   Analyzer zu PNG-Bildern gerendert, Bilder neu kodiert. Der HTML-Teil einer
   Mail wird auf eine Positivliste harmloser Elemente reduziert: keine Skripte,
   keine Formulare, keine externen Bilder, keine anklickbaren Links – das
   echte Linkziel erscheint beim Überfahren. Die Ansicht läuft zusätzlich in
   einem `sandbox`-iframe mit strikter Content-Security-Policy.
5. **Der Virenscanner hat ebenfalls kein Internet.** Signatur-Updates holt ein
   getrennter Dienst, der nie eine hochgeladene Datei sieht.

## Anonym und ohne Anmeldung

Die App kennt keine Konten, keine Passwörter und keine Sitzungen.

- **Der Link ist der Schlüssel.** Jede Analyse erhält eine zufällige
  128-Bit-Kennung. Nur wer sie kennt, kann das Ergebnis ansehen oder löschen.
  Den Link weiterzugeben heißt, das Ergebnis zu teilen.
- **Es gibt keine Liste.** Der Server bietet keine Möglichkeit, Analysen
  aufzuzählen. „Meine Analysen“ merkt sich ausschließlich der eigene Browser
  (lokaler Speicher) – in einem anderen Browser oder nach dem Löschen der
  Browserdaten ist die Liste leer; die Analysen bleiben über ihre Links
  erreichbar, bis sie ablaufen.
- **Nichts wird protokolliert.** Der Server schreibt kein Zugriffsprotokoll,
  speichert keine IP-Adressen und setzt keine Cookies. Gespeichert werden nur
  Bericht und Vorschaubilder – bis zum Ablauf (`RETENTION_HOURS`) oder bis
  jemand mit dem Link sie löscht. Die Originaldatei wird direkt nach der
  Analyse entfernt.
- **Vorgeschaltete Dienste gehören nicht dazu.** Ein Reverse-Proxy davor führt
  meist ein eigenes Zugriffsprotokoll, in dem auch die Kennungen stehen können.
  Wer Anonymität zusichern will, muss das dort ebenfalls abschalten.

## Grenzen – bitte lesen

- **„Keine Bedrohung gefunden“ ist kein Freibrief.** Brandneue oder gezielt
  gebaute Schadsoftware kann jeder Prüfung entgehen. Das Tool senkt das Risiko
  und begründet Verdachtsfälle; es ersetzt nicht den gesunden Zweifel.
- **Statische Analyse, keine Detonation.** Dateien werden zerlegt und geprüft,
  aber nicht in einer virtuellen Maschine ausgeführt und beobachtet.
- **Links werden nicht aufgerufen.** Bewertet wird die Adresse, nicht die
  Zielseite – bewusst, damit der Absender keine Rückmeldung erhält.
- RAR-, 7z-, CAB- und ISO-Archive prüft nur der Virenscanner als Ganzes; ihre
  Inhalte werden nicht einzeln aufgelistet. Verschlüsselte Archive und Dokumente
  sind für jeden Scanner undurchsichtig. Beides wird als Warnung gemeldet und
  nie als „Keine Bedrohung gefunden“ ausgegeben.
- Die Link-Ziele in der entschärften Ansicht dienen der Orientierung;
  maßgeblich ist die Liste im Reiter **Links**, denn was innerhalb der Mail
  angezeigt wird, bestimmt letztlich der Absender.
- In `.msg`-Dateien eingebettete weitere Outlook-Nachrichten werden nicht entpackt.
- Die Isolation beruht auf Linux-Containern. Für höhere Ansprüche lässt sich der
  Analyzer mit gVisor betreiben (`runtime: runsc` in `docker-compose.yml`).

## Konfiguration

Werte in `.env` setzen (Vorlage: `.env.example`).

| Variable | Standard | Bedeutung |
|----------|----------|-----------|
| `SANDBOX_BIND` | `127.0.0.1` | Adresse, an der die Oberfläche lauscht |
| `SANDBOX_PORT` | `8080` | Port |
| `SANDBOX_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Hostnamen, unter denen die Oberfläche aufgerufen werden darf (Schutz gegen DNS-Rebinding) |
| `MAX_UPLOAD_MB` | `50` | maximale Dateigröße |
| `RETENTION_HOURS` | `72` | Analysen werden danach automatisch gelöscht (`0` = nie) |
| `MAX_PENDING` | `20` | so viele Analysen dürfen gleichzeitig warten oder laufen; darüber hinaus wird der Upload kurz abgewiesen |

**Betrieb im Netzwerk:** Standardmäßig ist die Oberfläche nur vom selben Rechner
erreichbar. Wer sie freigibt (`SANDBOX_BIND`, Reverse-Proxy mit TLS, Hostname in
`SANDBOX_ALLOWED_HOSTS`), gibt sie für **alle** frei, die sie erreichen können –
es gibt bewusst keine Anmeldung. Wer den Kreis einschränken will, tut das davor:
im Reverse-Proxy, per VPN oder Firewall.

**Eigene YARA-Regeln:** `*.yar`-Dateien in ein Verzeichnis `rules/` legen und die
beiden auskommentierten Zeilen beim Dienst `analyzer` in `docker-compose.yml`
aktivieren. Im `meta`-Block steuern `severity`, `title` und `detail` die Anzeige
(Beispiele: `mailsandbox/analysis/rules/mailsandbox.yar`).

## Entwicklung

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[analyzer,dev]'
pytest                                   # Test-Suite

# Ohne Docker starten (Analyse als lokaler, netzwerkloser Unterprozess):
uvicorn mailsandbox.gateway.app:app_factory --factory --port 8080
```

Ohne `ANALYZER_URL` startet das Gateway die Analyse selbst. Jeder Auftrag läuft
dann in einem eigenen leeren Netzwerk-Namensraum (`unshare`). Ist das auf dem
System nicht möglich, werden Dokumente nicht gerendert und die Oberfläche weist
darauf hin. Für den Virenscan lokal `CLAMD_HOST=127.0.0.1` oder `CLAMD_SOCKET=…`
setzen; ohne Virenscanner wird jede Analyse als unvollständig markiert.

```
mailsandbox/
├── gateway/            Web-App: Upload, Berichte, Oberfläche (parst nie eine Datei)
├── analyzer_service.py interne HTTP-Schnittstelle des Analyzer-Containers
├── runner.py           startet den isolierten Auftrag, Virenscan, Gesamturteil
├── backends.py         Gateway → Analyzer (HTTP oder lokal), prüft dessen Antwort
├── clamav.py           clamd-Client
├── findings.py         Befunde und Bewertungsregeln
└── analysis/           der einzige Code, der feindliche Daten liest
    ├── job.py          Einstiegspunkt des isolierten Prozesses
    ├── core.py         rekursive Zerlegung in einen Dateibaum
    ├── filetype.py     Typ-Erkennung und Dateinamen-Prüfungen
    ├── mailparse.py    .eml und .msg
    ├── mailchecks.py   Absender- und Inhaltsprüfungen
    ├── urls.py         Link-Bewertung
    ├── htmlsafe.py     Entschärfung von Mail-HTML
    ├── documents.py    Office, RTF, PDF
    ├── archives.py     ZIP, TAR, GZIP
    ├── render.py       Bild- und Textvorschau
    ├── yarascan.py     YARA
    └── rules/          mitgelieferte Regeln
```

## Lizenz

GPL-3.0, siehe [LICENSE](LICENSE). Testmuster von Dritten: `tests/fixtures/README.md`.
