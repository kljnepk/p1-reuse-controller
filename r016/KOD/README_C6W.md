# C6W — checkpointy w aktualnym kontrolerze

C6V odebrany z iMaca: SHA256 567f032527c75d37967d99d87a0bc940e7e704d643708f22c4f4fc0fe0671821. Manifest 536/536, 415 plików kodu. Ponowny audyt i oba zestawy testów dały identyczne raporty. PARENT_ACCEPTANCE_C6V.json dokumentuje odbiór.

C6W rozszerza kontroler C6V. Bezpośrednio przed wznowieniem sprawdza jeszcze raz tożsamość źródła, niezmienność wybranego checkpointu, odzyskanego katalogu, konfiguracji wersji i kontekstu oraz powiązanie z planowaną próbą. Kontrola nie wykonuje HTTP. Przy braku legalnego stanu dotychczasowy mechanizm wyłącza gałąź, a C6W utrwala dodatkowe świadectwo STOP. Po restarcie późniejsze żądania trafiają do rzeczywistego węzła.

Sześć scenariuszy checkpointów, wszystkie przez CONTROLLER_C6W.py:

| Scenariusz | Tryb | Pierwszy wybrany punkt |
| --- | --- | --- |
| NORMAL | ACTIVE | CP3 |
| CP3_VERSION | ACTIVE | CP2 |
| CP3_CONTEXT_CP2_VERSION | CONSENSUS | CP1 |
| DUAL | CONSENSUS | CP2 |
| ALL_CONTEXT | CONSENSUS | STOP |
| ALL_VERSION | ACTIVE | STOP |

W czterech udanych scenariuszach następuje pełne siedem prób Delta, walidacja oraz rzeczywiste późniejsze użycie obu zapisanych wyników potomnych przez aktualną kolejkę. ACTIVE wykonuje też dodatkową próbę odróżniającą hipotezy, również z odzyskanego checkpointu. Dwa scenariusze odmowy nie wykonują nielegalnej próby; po STOP każde wykonuje dwa dalsze żądania fizycznie. Jeden restart przypada po zapisanym podzbiorze, drugi po zapisanym STOP.

Osobno ten sam C6W wykonuje oba pełne scenariusze C6V: ACTIVE i CONSENSUS, z anulowaniem pending, zmianą rewizji, utrwalonym wynikiem przed zmianą H, rekonsyliacją i pustym H w ACTIVE. Nie nazywamy ośmiu scenariuszy jednym epizodem.

W kwalifikacji oczekujemy 93 testów bramek (14 nowych, 49 regresji kolejki, 30 regresji źródła i checkpointów), 225 odrzuconych falsyfikacji (71 dla obecnych checkpointów oraz 154 dla obu trybów kolejki), w tym 58 z przeliczeniem hashów lub łańcucha. W ośmiu scenariuszach jest łącznie 10 rzeczywistych SIGKILL. Liczba testów nie jest procentem ukończenia.

Instalacja: jeden plik P1_C6W_JEDEN_PLIK_R001_20261113.sh z osadzonym wydaniem. Wymagany oryginalny wynik C6V w ~/implementacja_p1/do_odeslania oraz dotychczasowy Python. Instalator dodaje oddzielny katalog, zachowuje wszystkie 415 plików poprzednika, odmawia nadpisania. Wynik lub STOP pakuje do ZIP i prosi Finder o pokazanie pliku. Lokalna kwalifikacja Linux nie zastępuje uruchomienia na iMacu.

Następne zadania: predykat trzech współrzędnych w bieżącej kolejce oraz jeden ciągły scenariusz CONSENSUS od wielu H do pustego H. Końcowy odbiór całej macierzy zachowuje osobne wymagania zakresu i kontekstu cache. Szczegóły w CLAIM_MATRIX_C6W.json i GAP_REGISTER_C6W.json. Pełny P1 pozostaje celem; obecne wydanie nie otrzymuje jeszcze tego statusu.
