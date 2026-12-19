# Test-Dateien von Dritten

Diese Dateien sind harmlose, öffentlich verfügbare Testmuster. Sie werden nur
von der Test-Suite gelesen und nicht mit dem Programm ausgeliefert.

| Datei | Inhalt | Quelle | Lizenz |
|-------|--------|--------|--------|
| `strangeDate.msg` | Outlook-Nachricht mit Internet-Kopfzeilen | [msg-extractor](https://github.com/TeamMsgExtractor/msg-extractor) `example-msg-files/` | GPL-3.0 |
| `dde-test.docx` | Word-Dokument mit DDE-Feldern (startet nur den Taschenrechner) | [oletools](https://github.com/decalage2/oletools) `tests/test-data/msodde/` | BSD-2-Clause, © Philippe Lagadec |
| `autostart-macro.xls` | Excel-Datei mit harmlosem `Auto_Open`-Makro (Original: `encrypted/autostart-encrypt-standardpassword.xls`) | oletools `tests/test-data/` | BSD-2-Clause, © Philippe Lagadec |

Alle übrigen Testdaten (Phishing-Mail, EICAR-Testvirus, präparierte PDFs und
Archive) erzeugt `tests/conftest.py` zur Laufzeit. Der EICAR-String wird dabei
aus zwei Hälften zusammengesetzt, damit kein Virenscanner auf das Repository
anschlägt.
