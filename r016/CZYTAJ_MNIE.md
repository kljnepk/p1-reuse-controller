# P1 dla programisty · R016

Bieżącą implementacją jest katalog `KOD/`. Publiczne wejście to `KOD/CONTROLLER_C81.py`. W dwóch spośród 671 plików zmienił się kod odpowiedzialny za kontrolę rzeczywistego wyniku i migrację zapisanego stanu. Katalog `POMIAR_R016/` zawiera odbiór i audyt. Zasadę działania oraz zakres pomiarów opisuje `POMIARY/R016/METODYKA.md`. Materiał R015 z iMaca i oryginalne wersje zmienionych plików są w `POMIARY/R016/`.

Z katalogu wydania z Pythonem od 3.10 można wykonać poniższe polecenia.

```sh
python3 -I -B -S POMIAR_R016/run.py --wynik R016.json --stan postep_R016
python3 -I -B -S POMIAR_R016/run.py --sprawdz R016.json
python3 -I -B -S POMIAR_R016/run.py --raport R016.json --md R016.md
```

Do odtworzenia osobnego drzewa R015, np. do uruchomienia historycznego pomiaru R015, podaj nową nazwę katalogu. Polecenie sprawdza sumę każdego historycznego pliku.

```sh
python3 -I -B -S POMIAR_R016/run.py --odtworz-r015 R015_oryginal
```

## Dokumentacja poprzedniej wersji

# P1 dla programisty · pomiar R015

Wydanie zawiera cały odebrany na iMacu kontroler R014 i powtarzalny pomiar porównawczy. W katalogu `KOD/` jest dokładnie 671 plików z paczki R014. Wszystkie mają te same sumy SHA-256. W `POROWNANIE_R015/` są klient klasyczny, program przeprowadzający pomiar, adapter stanowiska oraz niezależny audyt wyników. Zestawienie treści zgłoszenia 1–15 z wykonaniem pozostaje w `POMIARY/KLASY_R014/RAPORT.md`.

Każda metoda dostaje ten sam strumień żądań. Przed i po kontrolowanej zmianie danych używamy tego samego procesu parsera w danym przebiegu. Nowy adapter pozwala zmienić prywatną tabelę konwertera oraz przyjąć potwierdzony wynik klasycznej pamięci. Powstaje w tymczasowej kopii kodu. Wszystkie reguły decyzyjne i ścieżki kontroli P1 są regułami odebranego R014. Uruchomienie zwykłego kontrolera z katalogu `KOD/` nadal używa oryginalnej aplikacji.

| Plik | Zastosowanie |
|---|---|
| KOD/CONTROLLER_C81.py | Główne wejście kontrolera, opisane niżej w instrukcji R014 |
| POROWNANIE_R015/run.py | Pełny odbiór, sprawdzenie wyniku, sporządzenie raportu dla danego komputera |
| POMIARY/POROWNANIE_R015/PROTOKOL.json | Pierwotnie ustalone dane, kolejność, polityki i miary |
| POMIARY/POROWNANIE_R015/UZUPELNIENIE.json | Dodatkowe kontrole po pierwszej technicznej parze |
| POMIARY/POROWNANIE_R015/RAPORT.md | Metoda pomiaru oraz interpretacja kosztów i błędów |
| POMIARY/POROWNANIE_R015/LINUX.zip | Pełny wynik pierwszego pomiaru na Linuksie, wraz z zegarami, żądaniami i zapisami dostaw |

Po rozpakowaniu w katalogu wydania, z Pythonem 3.10 lub nowszym, można wykonać poniższe polecenia. W razie przerwania powtórz pierwsze z tym samym katalogiem postępu. Ukończone bloki są związane z wersją wydania i hostem. Czas nowego bloku pochodzi z jednego przebiegu obejmującego wszystkie pięć metod.

```sh
python3 -I -B -S POROWNANIE_R015/run.py --wynik R015_wynik.json --stan R015_postep
python3 -I -B -S POROWNANIE_R015/run.py --sprawdz R015_wynik.json
python3 -I -B -S POROWNANIE_R015/run.py --raport R015_wynik.json --md R015_wynik.md
```

Do danych roboczych i raportów używaj odrębnych katalogów. Instalator korzysta z katalogu postępu projektu, tymczasowego stanowiska, wersjonowanego katalogu paczki oraz katalogu raportów.

## Instrukcja dla rdzenia R014

# P1 dla programisty · R014

Wydanie obsługuje kilka lokalnych klas jednego węzła. W przykładzie ten sam proces parsera obsługuje obie postacie nazwy opcji. Każda klasa zdobywa własny wynik źródłowy, przeprowadza próby po rozbieżności i zapisuje własne reguły. Sąsiad może zwrócić wcześniej wyuczoną wartość, gdy druga klasa czeka na zakończenie naprawy.

| Plik | Jak go użyć |
|---|---|
| KOD/CONTROLLER_C81.py | Główny kontroler. Parametry `--code KOD --work KATALOG` wybierają wydanie i stan. Dla kontraktu `profile=LOCAL_CLASSES_R014` dodaj `--submit ID --coord JSON` albo `--read-result ID`. Uruchomienie bez żądania przygotowuje klasy i wznawia oczekującą pracę. |
| KLASY_R014/design.py i scope_trial.py | Uruchamialny przykład kompletnej konfiguracji, trzech komunikujących się usług i klientów. Część `schema.local_classes_r014` opisuje rozłączne wartości jednego z pól wejściowych. |
| KOD/LOCAL_ROUTER_R014.py i LOCAL_ENGINE_R014.py | Przydział klienta, trwały wynik i wykonanie pełnego cyklu P1 w obrębie każdej klasy. |
| KOD/SERVICE_R014.py | Jeden węzeł docelowy z jednym dziennikiem wszystkich wywołań parsera i potwierdzonych dostaw. |
| KOD/AS_FILED_SOURCE_C6L.txt | Tekst techniczny 1–15, użyty w tabeli odbioru. |
| POMIARY/KLASY_R014/RAPORT.md | Wyniki, ograniczenia, rozliczenie zastrzeżeń i położenie dowodów. |

Po rozpakowaniu paczki można uruchomić cały odbiór na macOS albo Linuksie z Pythonem co najmniej 3.10. Polecenia należy wykonać w rozpakowanym katalogu.

```sh
python3 -I -B -S KLASY_R014/run.py --wynik R014_wynik.json --stan R014_postep
python3 -I -B -S KLASY_R014/run.py --sprawdz R014_wynik.json
```

Wynik zwykłego klienta pochodzi z jego rejestru publikacji. Dostawa do odbiorcy roboczego i późniejsza ostateczna odpowiedź mają odrębne zapisy. Po naprawie domyślny tryb przed wysłaniem wykonuje kontrolę fizyczną. Tryb `delivery=sampled` dopuszcza wcześniejsze dostawy. W tym trybie klient otrzymuje również status i historię kontroli. Wcześniejsza pojedyncza klasa ma własną ścieżkę wznowienia. Uaktualnienie jej zapisanych wyników weryfikuje obie wersje czytników w jednej transakcji.

## Poprzednie wydanie R013

# P1 dla programisty · R013

Kontroler udostępnia pełny wynik parsera liczb. Ścieżkę wybiera jawna deklaracja `schema.result_contract.kind=PARSER_FULL_VALUE_R013` w konfiguracji zwykłego kontrolera. Wersja zawiera rdzeń P1, materiał historyczny i źródła eksperymentu. Wcześniejszy profil binarny zachowuje własne znaczenie wyniku. Migracja czytnika sprawdza starą historię i pozwala nadal odczytać istniejące publikacje.

| Położenie | Zastosowanie |
|---|---|
| KOD/CONTROLLER_C81.py | Wspólny punkt wejścia dla kontrolera i odczytu rozstrzygniętego żądania przez `--read-result ID` |
| KOD/VALUE_CONTROLLER_R013.py i KOD/VALUE_OUTCOME_R013.py | Pełna treść wyniku oraz etapy użycia, kontroli i publikacji |
| WARTOSC_R013/design.py | Przykład kontraktu, przygotowania usług i rzeczywistych zadań |
| POMIARY/WARTOSC_R013/RAPORT.md | Wyniki, mapa punktów 1–15 i pozostałe zadania |
| WARTOSC_R013/run.py | Odbiór bieżącego wydania i weryfikacja istniejącego wyniku |
| KOD/AS_FILED_SOURCE_C6L.txt | Techniczny tekst odniesienia 1–15 |

Uruchom w katalogu tego wydania z Pythonem 3.10 lub nowszym. Poniższy zapis tworzy plik wyniku oraz katalog postępu w bieżącym katalogu.

```sh
python3 -I -B -S WARTOSC_R013/run.py --wynik R013_wynik.json --stan R013_postep
python3 -I -B -S WARTOSC_R013/run.py --sprawdz R013_wynik.json
```

Domyślny sposób dostawy **po naprawie** sprawdza kandydata przed wydaniem. Tryb pomiarowy `delivery=sampled` umożliwia rzeczywistą wcześniejszą dostawę. Wtedy `audit_every` wyznacza dalsze kontrole, zaczynając od pierwszej dostawy danej rewizji. Zapis odbiorcy utrwala każdy rzeczywisty skutek. Ma to znaczenie zwłaszcza przy rozbieżności odkrytej dopiero po wysłaniu. Nowy profil ma zakres jednej źródłowej klasy równoważności dla danego przebiegu.

## Instrukcja historyczna z wydania R012

# P1 dla programisty · R012

Bieżący rdzeń P1 ma 659 plików i odpowiada bajt w bajt wydaniu R011. R012 wprowadza pomiar diagnostyki rzeczywistego parsera, z kontrolą zakresu ponownego użycia i kosztu od pierwszego wywołania.

| Plik | Przeznaczenie |
|---|---|
| KOD/CONTROLLER_C81.py | Zwykły punkt wejścia kontrolera |
| KOD/AS_FILED_SOURCE_C6L.txt | Tekst odniesienia, punkty 1–15 |
| POMIARY/PARSER_R012/RAPORT.md | Wynik pomiaru, granica znaczenia etykiety i otwarte zadania |
| POMIARY/PARSER_R012/PROTOKOL.json | Z góry ustalone przypadki, metody i limity |
| PARSER_R012/run.py | Odbiór na bieżącym komputerze, wznowienie i sprawdzenie wyniku |
| POMIARY/PARSER_R012/ | Ślady kwalifikacyjne Linuksa, oryginalny wynik R011 z iMaca i manifest jego wydania |

Odbiór wymaga Pythona 3.10 lub nowszego i standardowej biblioteki. W rozpakowanym wydaniu można wykonać `python3 -I -B -S PARSER_R012/run.py --wynik wynik.json --stan postep`. Instalator z opcją `--zapisz` wykonuje ten odbiór i zapisuje aktywną paczkę dla programisty w projekcie. Odrębne stany i dane tymczasowe powstają dla każdej próby.

## Dokumentacja odziedziczonego rdzenia R011

Punktem wejścia pozostaje `KOD/CONTROLLER_C81.py`. R011 dodaje konfigurowane próbkowanie przeznaczone dla skończonego schematu komórek. Wybór dotyczy nowego wykonania i jego zapisanego kontraktu. Dotychczasowe kontrakty używają pełnej walidacji R010.

| Element | Zawartość |
|---|---|
| `KOD/AS_FILED_SOURCE_C6L.txt` | Tekst zastrzeżeń 1–15 używany jako odniesienie dla implementacji |
| `KOD/VALIDATION_R011.py` | Konfiguracja próbek, ograniczenie przedziałów i wiązanie dowodu z ich fizycznie sprawdzonymi końcami |
| `KOD/REPAIR_SCOPE_R009.py`, `KOD/AUTHORITY_R010.py` | Włączenie kryterium w naprawę, zakres reguły i sprawdzanie dowodu przez działający kontroler |
| `KOD/UPGRADE_R011.py` | Transakcyjne przeniesienie powiązań kodu wcześniejszych uruchomień |
| `RDZEN_R011/` | Uruchomienie rzeczywistych klientów, osobny odczyt CSV, kontrola klasyczna, badanie przerwań i zgodności |
| `POMIARY/RDZEN_R011/PROTOKOL.json` | Wybór kursów, pytań, kryterium i metryk sprzed odczytu nowych odpowiedzi |
| `POMIARY/RDZEN_R011/RAPORT.md` | Wyniki z objaśnieniem, koszt, kontrprzykład i ograniczenia |
| `POMIARY/RDZEN_R011/LINUX/` | Odtwarzalne wyniki każdej próby, w tym kolejność obserwacji i skutków |
| `POMIARY/RDZEN_R011/R010/` | Oryginalny manifest R010 i poprzednie wersje zastąpionych plików |

## Wybór kryterium

W kluczu `schema.validation_sampling` obiekt `{"kind":"bracketed_axis_v1","axis":"range.offset","calibration":[4,6,8,10,12]}` konfiguruje przykładowy profil z pomiaru. Oś musi należeć do pól zmiennych schematu, a lista musi zawierać przynajmniej dwie różne, rosnące, dozwolone wartości całkowite. Wymagany jest format zakresu `unanimous_cells_v1`. Próbki wybiera implementator przed badaniem. Różnica etykiet na końcach, rozbieżność hipotez lub brak sprawdzonego przedziału prowadzą do odczytu węzła. Kontroler zapisuje oba identyfikatory komórek dla każdej dopuszczonej pozycji i wiąże je z obserwacjami walidacyjnymi w tym samym kontekście. Zmiana kryterium w rozpoczętym wykonaniu narusza tożsamość zapisanego kontraktu.

## Odbiór i zapis w projekcie

Wymagany jest Python 3.10 lub nowszy na macOS albo Linuksie, z biblioteką standardową. Z pobranego pliku uruchom `python3 -I -B -S P1_RDZEN_R011_AKTUALIZUJ.pyz --zapisz`. Domyślny katalog to `~/implementacja_p1`. Opcja `--projekt` pozwala wskazać inny. Zakończone etapy są weryfikowane i wznawiane po ponownym uruchomieniu. Każdy pełny odbiór umieszcza rezultat w `do_odeslania/`. Na macOS Finder wskazuje ten ZIP.

Kopia instalatora znajduje się w `narzedzia/`, opis pomiaru w `audyty/P1_R011_POMIAR.md`, a zatwierdzone źródła w `dla_programisty/AKTUALNE/KOD/`. Bieżące archiwum dla programisty ma stałą ścieżkę `dla_programisty/AKTUALNE/P1_DLA_PROGRAMISTY.zip`. Przełączenie następuje po odbiorze. Wcześniejsze wydania są dostępne w `dla_programisty/wydania/`.

Po rozpakowaniu wydania można niezależnie uruchomić `python3 -I -B -S RDZEN_R011/run.py --wynik wynik.json --stan punkty_wznowienia`. Istniejący wynik sprawdza `python3 -I -B -S RDZEN_R011/run.py --sprawdz wynik.json`. Wszystkie usługi działają lokalnie. Polecenie `python3 -I -B -S RDZEN_R011/rodzic.py nowy_katalog` odtwarza oryginalne pliki R010. Polecenie `python3 -I -B -S P1_DLA_PROGRAMISTY.zip` weryfikuje manifest całego archiwum.
