# P1 C6L R001 — trwały kontroler cyklu przyczynowego

**Nowy zakres:** jedna instancja nowego eksperymentu, jedna baza `MACHINE.sqlite`, trzy oryginalne fizyczne usługi i jeden kontroler przyjmujący żądania. Kontroler sam wybiera przejścia: pomiar → niezgodność → kwarantanna → źródło E1 → Δ → próby podzbiorów → H → dodatkowe próby → walidacja → świadectwa → reuse/fallback.

Nie uruchamiamy ponownie starego C6K. Jego ZIP, manifest 321 plików i 286 źródeł są wejściem tylko do odczytu. Do nowego katalogu kopiowane są **bajtowo identyczne** źródła. Oryginalny solver, SQL, JOIN, generator `GRAMMAR_C6G`, `CPBRIDGE_C6H`, `CP_C5R` oraz kernel i odbiorca C6K nie są poprawiane ani podmieniane.

## Co wdrożono

- Trwałe stany kontrolera, kolejka żądań, dziennik prób, operacji origin i zleceń odbiorcy.
- Dwie naprawy prowadzone przez ten sam kod na podstawie fizycznych obserwacji. Scenariusz zmienia świat i dostarcza żądania — nie wywołuje ręcznie kolejnych kroków naprawy.
- Pierwsze Δ: cztery pola, wszystkie 15 niepustych podzbiorów. Drugie Δ: jedno pole, jeden podzbiór i dodatkowy fizyczny rozstrzygacz. H: 4→2→1, następnie 2→1.
- Źródłowe checkpointy E1 dla każdej naprawy; prawdziwe wznowienia CP2/CP3. Osobny przypadek kwalifikacyjny: natywny CP1 po odrzuceniu CP2 ze starą wersją i odmowa przy niezgodnym kontekście.
- Zgodna etykieta pomiaru kontrolnego nie odnawia automatycznie starego dowodu: generacja lease musi odpowiadać generacji świadectwa. Niezgodność wymusza odwołanie i fallback.
- Oddzielenie H od uprawnienia: nowe płatne walidacje przed publikacją, następnie odrębny certyfikator i generacja sprawdzana przy fizycznym zapisie skutku.
- Dwa rzeczywiste SIGKILL procesu kontrolera: po zapisie pierwszej próby oraz po fizycznym commit odbiorcy, ale przed lokalnym ACK. Usługi pozostają te same. Restart nie uruchamia od nowa historii i nie powtarza zapisanego skutku.
- Fallback do origin poza objętym dowodem zakresem; odrzucenie niepoprawnego schematu bez wywołania origin.

## Jawne granice

To **nie pełny P1**: znane kontrakty graf/SQL/JOIN w osobnym lokalnym certyfikatorze, deklarowany słownik operatorów, publiczna polityka pomiarów kontrolnych, początkowy bootstrap GRAPH i SQL z oryginalnego `RUN_C6D.exercise`. Administrator testu kontroluje dwa przejścia badanej usługi, ale nie przekazuje kontrolerowi gotowych H ani instrukcji naprawy.

Restart dotyczy kontrolera przy nadal działających usługach i tych samych epokach. Nie jest testem wyłączenia całego komputera ani awarii w każdym możliwym miejscu. Niejednoznaczne wysłane wywołanie origin kończy się STOP, nie ślepą retransmisją. Idempotentne wznowienie dotyczy udokumentowanego zlecenia do fizycznego odbiorcy.

Późniejsza niezgodność z origin ma ścieżkę kwarantanny w kodzie, ale w tym konkretnym przebiegu wszystkie cztery kontrole po ACK były zgodne. Nie deklarujemy testu późnej niezgodności w tej edycji ani przewagi nad SOTA. R064A OPT i prywatny heldout nie są odczytywane przez instalator.
