# P1 C70 — pełny przebieg na nowym schemacie

## R002, 15 listopada 2026 — poprawka po STOP na iMacu

R001 zatrzymał się na `UNEXPECTED_ACCEPT_CONTROLLER_PRIVATE_FILE_READ_BLOCKED`. To rzeczywisty błąd blokady odczytu: otwierana ścieżka była rozwijana przez `resolve()`, ale katalog roboczy używany do porównania nie był rozwijany. Dowiązanie w ścieżce katalogu tymczasowego wystarczało, aby ten sam katalog miał dwa różne zapisy. Na zachowanym kodzie R001 odtworzono różnicę: ścieżka bezpośrednia blokowana, alias tego samego katalogu dopuszczony. Log użytkownika nie zawiera konkretnej ścieżki tymczasowej; jej przebieg na jego Macu nie był odczytany.

R002 normalizuje katalog kodu i katalog roboczy przed utworzeniem blokady. Istniejący test odczytu pozostaje, a cały jego fixture korzysta teraz z jawnego dowiązania. Dodano dziesięć kontroli: dwie kanoniczności, sześć form dostępu do prywatnego pliku, alias bazy i legalny publiczny plik o podobnym prefiksie. Liczba bramek nowego schematu wzrosła z 30 do 40. Zmiana wykonywalnego kontrolera obejmuje jedną linię; algorytm naprawy i warunki akceptacji naukowej nie zostały osłabione.

Nowy katalog i wynik: `P1_R070C72_C70_NATIVE_SCHEMA_R002_20261115`. R001 i jego STOP pozostają bez zmian. R002 ponawia pełne scenariusze i audyty od przypiętego natywnego C6Z. Wykonanie Linux nie zastępuje ponownego wykonania na Darwin. Opis funkcjonalny poniżej zachowuje granice C70; poprawka nie zamyka pozostałego ciągłego cyklu nowego schematu.

## Co mamy

C6Z został wykonany na iMacu (Darwin). Załączony wynik ma SHA256 cf63b2a0b9d1913d4fd38f6036ec1e2b547d16376829c367a01a9bea8edaabe1. Zweryfikowano wszystkie 999 wpisów manifestu i ponowiono audyt dowodów. To przyjęta podstawa C70, nie nowa deklaracja uniwersalności.

C70 dodaje tryb SCHEMA_NATIVE_C70 do jednego punktu wejścia. Wcześniejszy profil pozostaje wykonawczą regresją. Zachowane są wszystkie 468 plików C6Z. Nowy tryb używa tego samego trwałego planisty C6U, kontroli wysyłki, potwierdzeń C6M/C6L, jądra SQLite i mechanizmu hipotez C6Z. Dodane są opis współrzędnych, fizyczny most checkpointów i naprawa działająca na tym opisie. Nie tłumaczymy nowych nazw na dawne graph.credit/sql.stock.

Działający przebieg nowego trybu:
1. Dwie osobne usługi przygotowują dane. Wskazany węzeł w trzecim procesie wykonuje własną regułę. Kontroler otrzymuje rzeczywiste odpowiedzi i zachowuje oryginalne E1, Y1 oraz dwa wcześniejsze checkpointy.
2. G1 jest jawną wykonywalną relacją opisaną współrzędnymi. W testach ma inną postać i wartość niż dawny przykład. Stan, żądanie i zakodowane dane przekazywane usługom nie używają schematu GRAPH/SQL.
3. Kontroler najpierw rzeczywiście zużywa zachowane Y1, a dopiero potem pobiera wynik odniesienia E2. Jeden przypadek jest zgodny, drugi ujawnia błąd. Reguła węzła nie zmienia się między E1 a E2.
4. Sam wyznacza cztery różnice i wykonuje wszystkie 15 niepustych podzbiorów podstawień. Każda próba korzysta z oryginalnego checkpointu; pozostałe wartości E1 są zachowane. Zmiana obejmuje zarówno żądanie, jak i jego przygotowaną reprezentację.
5. Z fizycznych kontrastów konstruuje rodzinę H. Wykonuje dodatkowe próby w punktach, w których H się nie zgadzają, i eliminuje hipotezy na podstawie odpowiedzi. Audyt samodzielnie odtwarza rodzinę oraz wybór tych pytań.
6. Po zadeklarowanej walidacji tworzy klasy potomne z G1 i relacją czterech pól. Późniejsze żądania korzystają z konkretnych zapisanych wyników, wykonując trwałe efekty. Po SIGKILL efekt jest uzgadniany, a nie powielany.

To nadal P1: błąd ponownego użycia prowadzi do interwencji w zachowanym stanie i lokalnej zmiany warunku. Wyuczony predykat nie jest gotowym polem wejściowym. Korzystanie z arytmetyki liniowej i SQLite nie zmienia tej sekwencji; skończona rodzina hipotez jest częścią pierwotnego opisu P1.

## Co sprawdzamy

Dwanaście wcześniejszych scenariuszy przechodzi przez CONTROLLER_C70 w profilu referencyjnym, z niezmienionym kodem C6Z. Zachowane: 19 SIGKILL, 24 efekty potomne, 7 anulowań, 136 wcześniejszych bramek, 42 sprawdzenia rdzenia i 350 falsyfikacji.

Sześć nowych scenariuszy używa schematu natywnego:
- NATIVE: pełna naprawa czteropolowej relacji z aktywnymi pytaniami i późniejszymi efektami.
- RENAMED_SCALED: inne nazwy, przesunięte wartości, zmieniona skala, inny G1 i kodowanie danych; ten sam kod kontrolera.
- LATEST_LEGAL_CP1: rzeczywista usługa przygotowania zmienia deklarowaną wersję, najpóźniejszy checkpoint przestaje pasować; kontroler wybiera wcześniejszy, pomija pierwszą usługę i ponawia drugą.
- NO_LEGAL_CP: obie usługi zmieniają wersje; żadna próba z checkpointu nie trafia do węzła. Żądania idą do zwykłego wykonania.
- THREE_TERM_ABLATION: ograniczenie języka do trzech składników daje puste H i brak aktywnych klas potomnych. To kontrola, że wynik wymaga rozszerzenia języka.
- SEARCH_BUDGET_ABLATION: wyczerpanie budżetu ma osobną przyczynę i również wyłącza ponowne użycie. Nie jest nazywane dowodem pustego H.

Przewidziane: 75 prób podzbiorów Δ, dodatkowe aktywne próby, 8 SIGKILL, 6 późniejszych efektów potomnych; ponadto 40 bramek nowego schematu i 32 falsyfikacje, z czego 14 ma przeliczone skróty lub podpisy. Dokładne liczniki fizycznych wywołań są w raporcie wynikowym. Liczba pominiętych wcześniejszych wywołań podczas replay nie jest wynikiem całkowitego zysku kosztowego: diagnoza i walidacja też kosztują.

Reguła usługi pozostaje w danych procesu roboczego. Kontroler ma blokadę odczytu plików prywatnych i bazy usługi oraz blokadę wykonywania jej kodu. Audyt dopiero po wykonaniu czyta prawdziwą regułę i sprawdza odpowiedzi oraz cały zadeklarowany skończony zakres. To kontrola dostępu na poziomie zaufanego programu Python, nie izolacja systemowa przed złośliwym kontrolerem.

## Granice wyniku

Są dwa różne pytania:
- Pełny profil referencyjny P1 1–15 został wcześniej odebrany. C70 nie unieważnia tego odbioru.
- Uniezależnienie całej maszyny od dawnego przykładu jest szerszym zadaniem. C70 przenosi nowy schemat przez rzeczywisty pierwszy cykl naprawy i ponownego użycia. Nie przenosi automatycznie każdego dawnego wariantu ciągłego życia maszyny.

W nowym trybie kolejne naprawy po pierwszej rewizji są celowo wyłączane do bezpiecznego zwykłego wykonania. Nie ma jeszcze wspólnego scenariusza nowego schematu obejmującego zmianę kontekstu, późną sprzeczność, anulowanie rzeczywiście oczekujących wysyłek, ponowną naprawę i ciągłą rotację wielu H. Takie mechanizmy działają w zachowanym profilu referencyjnym; ich wspólne użycie w nowym trybie jest kolejnym blokiem pracy.

Zmiana wersji usługi w teście jest zmianą rzeczywistego identyfikatora zgodności odczytywanego z działającej usługi. Nie przedstawiamy jej jako migracji kodu lub przeniesienia usługi na inny host. Język nadal jest skończony i całkowitoliczbowo-liniowy. Dwie nowe konfiguracje schematu i warianty kontrolne są jawnymi, odtwarzalnymi zadaniami syntetycznymi, nie tajnym zewnętrznym benchmarkiem.

## Co dalej i ile zostało

Do celu „P1 niezależne od tego przykładu, z zachowaniem własnej logiki” pozostają dwa większe bloki implementacyjno-testowe oraz końcowy odbiór:
1. Wspólny ciągły przebieg na nowym schemacie: późne sprzeczności, prawdziwe oczekujące operacje, nowa rewizja, wielohipotezowa zgodność/rozbieżność, puste H i zmiana kontekstu. Warunek ukończenia: jeden działający kontroler przechodzi te zdarzenia po restartach, bez podmiany źródła E1 i bez dublowania efektów.
2. Próba użyteczności na nowych obciążeniach: schematy i reguły nieużywane przy dopasowywaniu implementacji, pełny koszt diagnozy/walidacji i późniejszej pracy, porównanie z wykonaniem bez ponownego użycia oraz ablacje mechanizmu P1. Warunek ukończenia: wiemy, gdzie P1 pomaga, gdzie kosztuje więcej i kiedy odmawia uogólnienia.
3. Odbiór na iMacu i zamknięcie macierzy wymagań dla uzgodnionego rozszerzonego profilu. Jeśli poprzednie próby ujawnią błąd, poprawiamy konkretny błąd przed odbiorem.

To zakres pracy, nie obietnica określonej liczby kolejnych paczek. Procent „pełności” wyliczony z liczby testów byłby mylący. Nie trzeba obiecywać dowolnych operatorów, dowolnych danych i przewagi nad całym stanem techniki, żeby osiągnąć uczciwie zdefiniowany cel implementacji.

## Uruchomienie

Pobierz P1_C70_JEDEN_PLIK_R002_20261115.sh do Downloads i użyj polecenia z przypiętym SHA. Potrzebny jest natywny wynik C6Z wskazany na początku oraz Python co najmniej 3.10. Nie ma pobierania zależności.

Nowy etap: ~/implementacja_p1/narzedzia/P1_R070C72_C70_NATIVE_SCHEMA_R002_20261115. Oryginały pozostają bez zmian. Zapisujemy kod, opis pól, dowody z usług, bazy, raporty i logi. ZIP wynikowy powstaje w ~/implementacja_p1/do_odeslania; skrypt wywołuje pokazanie go w Finderze. Oddzielamy kwalifikację Linux od wykonania Darwin na iMacu. Przy STOP zachowaj paczkę diagnostyczną i log.
