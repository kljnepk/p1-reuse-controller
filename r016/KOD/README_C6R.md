# P1 C6R R001 — pierwotne E1, zwykłe identyfikatory żądań

Wydanie naprawia lukę wykrytą po C6Q: próby naprawcze korzystały ze świeżego wykonania o danych E1. C6R zapisuje źródłowy wynik i dokładny katalog checkpointów przed drugim wykonaniem, wiąże je z tym samym E1 i używa ich w naprawie bez ponowienia źródła. Obejmuje także pierwotne identyfikatory checkpointów GRAPH, nie tylko równość wartości pól.

Ten sam kontroler otrzymuje zwykłe identyfikatory żądań. Zgodność Y1/Y2 kończy porównanie bez naprawy; niezgodność uruchamia naprawę. Żądanie niespełniające G1 wykonuje origin. Dawny specjalny identyfikator C6P:E2 jest w scenariuszu B użyty dla zgodnej odpowiedzi i nie wymusza błędu.

Dwa przebiegi A/B obejmują pierwotne użycie Y1, zgodność, niezgodność, 7 prób z zachowanych checkpointów, wielohipotezowe klasy potomne, spór, wymianę rewizji i 4 późniejsze użycia Ychild. W B kontroler jest rzeczywiście przerwany przez SIGKILL po pierwszej próbie; usługi działają dalej. Wznowienie zachowuje źródło i nie dubluje prób.

Audytor przelicza fizyczne wyniki GRAPH/SQL/JOIN i dowody pochodzenia bez importu nowego kontrolera ani bramki SOURCE_C6R. Oddzielne testy bramki uruchamiają rzeczywisty walidator na kopiach stanu. Testy manipulacji obejmują ponowne hashowanie zmienionych dowodów.

## Uruchomienie
Pobierz ZIP wydania i P1_C6R_BEZ_TXT_20261111.sh do Downloads. Nie rozpakowuj ZIP-a. Pozostaw natywny wynik C6Q w ~/implementacja_p1/do_odeslania/.

```bash
/bin/bash "$HOME/Downloads/P1_C6R_BEZ_TXT_20261111.sh"
```

START zachowuje dotychczasowy interpreter ~/Downloads/P1_GRID2OP_R016.108a_0ig/venv/bin/python. Sprawdza sumę ZIP-a, CRC, manifest i instalator. Instalator przed utworzeniem nowej gałęzi sprawdza natywny ZIP C6Q, wszystkie 396 elementów oraz 353 źródła. Odmawia nadpisania. Finder wskazuje wynik, a przy błędzie diagnostykę STOP. Po STOP nie ponawiaj tej edycji.

## Granice
To ograniczony profil GRAPH/SQL/JOIN i skończona rodzina hipotez. C6R usuwa wskazaną lukę tożsamości E1 oraz specjalną obsługę identyfikatora E2. Nie jest ogólnym adapterem dowolnych programów. Nie zamyka wszystkich zastrzeżeń 1–15. Pusty H, oczekujące wydania podczas rewizji, pełne negatywne konteksty, wariant trzech współrzędnych i rozróżniające wznowienie wymagają kolejnych etapów. Certyfikator zna lokalny kontrakt; nie ma dowodu przewagi. Test pierwotnego niewłaściwego Y1 dotyczy izolowanego odbiorcy SQLite.

Kod i historyczne wyniki C6Q pozostają niezmienione. Jego wcześniejsze deklaracje kompletności są zachowane jako historia; niniejsze wydanie uwzględnia korektę oceny pochodzenia E1.
