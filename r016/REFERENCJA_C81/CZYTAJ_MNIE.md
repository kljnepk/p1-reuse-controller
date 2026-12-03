# P1. Pakiet dla programisty

Wydanie źródłowe C81 z przykładem integracji C83T, 18 listopada 2026 r. P1 jest kontrolerem ponownego użycia wyników w wieloetapowym procesie obliczeniowym. Kontroler przechowuje wynik oraz stan pozwalający wznowić obliczenie. Gdy ponowne użycie wyniku daje błędną decyzję, kontroler może odtworzyć ten stan, zmienić wybrane pola wejścia i sprawdzić, która zmiana odpowiada za różnicę. Następnie weryfikuje warunki ponownego użycia, publikuje lokalną regułę albo kieruje kolejne żądania do zwykłego wykonania usługi.

## Pierwsze uruchomienie

Wymagania przykładu to Python 3.10 lub nowszy, SQLite z biblioteki standardowej, macOS albo Linux oraz dostęp do lokalnych portów TCP. Rozpakuj ZIP i przejdź do katalogu zawierającego ten dokument. Poniższe polecenie tworzy tymczasowy katalog, uruchamia trzy procesy usług i pełny sterownik, a następnie sprawdza wynik niezależnym programem. Przykład korzysta z dołączonego rozkładu.

```sh
python3 -I -B -S PRZYKLAD_ZTM/URUCHOM.py
```

Na 99 zapytaniach oczekiwany wynik to 99 prawidłowych odpowiedzi końcowych, 129 faktycznych wywołań usługi docelowej i dwa wcześniej zapisane błędne skutki. Aby obejrzeć bazy i logi po wykonaniu, użyj nowej nazwy katalogu.

```sh
python3 -I -B -S PRZYKLAD_ZTM/URUCHOM.py --wynik ../P1_PRZYKLAD_WYNIK_01
```

## Gdzie zacząć czytanie kodu

| Plik lub katalog | Rola |
|---|---|
| `KOD/CONTROLLER_C81.py` | Aktualny punkt wejścia. Obsługuje kolejkę, wznowienie po przerwaniu, monitoring i zapis wyniku. Część metod dziedziczy z wcześniejszych wersji. |
| `KOD/RUNTIME_C81.py` i `KOD/OUTCOMES_C81.py` | Wysłanie decyzji do odbiorcy oraz złożenie wyniku z trwałym zapisem skutku i jego weryfikacji. |
| `KOD/CONTROLLER_SCHEMA_C70.py`, `KOD/CONTROLLER_C74.py`, `KOD/CONTROLLER_C78.py` | Odtworzenie stanu, próby z podzbiorami zmian, walidacja i dwa tryby wyboru kolejnych pytań. |
| `KOD/RELATIONS_C6Z.py`, `KOD/KERNEL_C6D.py` | Synteza kandydatów na relację i operacje na rejestrze obserwacji, klas oraz certyfikatów. |
| `KOD/RUN_CHECKPOINTS_C81.py` | Samodzielny, powtarzalny przykład uruchomienia oryginalnego C81 z jego referencyjnymi usługami. |
| `KOD/README_C81.md`, `KOD/AS_FILED_SOURCE_C6L.txt` | Opis wydania, granice testów i zachowany tekst wymagań źródłowych. |
| `PRZYKLAD_ZTM/` | Oddzielna adaptacja usługi do rozkładu tramwajów, dane, metody porównawcze i audyt. `experiment.py` buduje kopię wykonawczą C81, podstawia program usługi i wiąże jego sumę kontrolną. |
| `ARCHIWUM_C82/KOD/` | Trzynaście plików dawnego pomiaru kosztu diagnozy. Do historycznego odtworzenia i weryfikacji pochodzenia służy komplet danych w osobnym ZIP-ie C82 wymienionym w `ODBIOR/ZRODLA.json`. |
| `NARZEDZIA/P1_C83T_POBIERZ_ZTM_R002.py` | Samodzielny kolektor publicznego rozkładu i czterech aktualizacji ZTM. |
| `ODBIOR/` | Źródła wydań, wynik kwalifikacji na iMacu i skróty. Manifest całego pakietu jest w `MANIFEST.json`. |

W katalogu KOD znajduje się pełny zestaw **649 plików referencyjnego C81**, w tym 478 plików Pythona. Wraz z modułami wykonawczymi zachowano zależności historyczne, deklaracje, testy i dokumentację. Program używa części plików do weryfikacji pochodzenia i zgodności wersji. Trzy pliki z sufiksem C81 w pierwszych dwóch wierszach tabeli pełnią rolę punktów wejścia do znacznie większej implementacji.

Referencyjna ścieżka integracji ma trzy usługi o rolach A, B i TARGET. Sterownik dostaje publiczny kontrakt wejściowy, adresy lokalnych usług i swój katalog roboczy. Usługi wykonują przygotowanie i obliczenie docelowe, prowadząc własne rejestry. Żądania przyjmuje kolejka `l_inbox`. Kiedy usługi są uruchomione, standardowy sposób obsługi kolejki to `python3 -I -B -S KOD/CONTROLLER_C81.py --code KOD --work KATALOG_ROBOCZY`. Działający przykład pokazuje pełne przygotowanie środowiska, wprowadzenie żądania i odczyt odpowiedzi.

## Oryginalny C81

Jedną ścieżkę odtworzenia można uruchomić na oryginalnym kodzie i usługach referencyjnych. Wybierz nowy katalog wyniku.

```sh
python3 -I -B -S KOD/RUN_CHECKPOINTS_C81.py --code KOD --work ../P1_CP2_WYNIK_01 --case DEFAULT_CP2
```

Pełny plan kwalifikacji ma 24 etapy. Uruchamia lokalne procesy testowe, część z nich celowo przerywa i tworzy osobne bazy SQLite. Poniższe polecenia umieszczają ich wyniki w nowym katalogu obok rozpakowanej paczki.

```sh
mkdir ../P1_KWALIFIKACJA_01 &&
mkdir ../P1_KWALIFIKACJA_01/WORK ../P1_KWALIFIKACJA_01/LOGI &&
python3 -I -B -S KOD/RUN_QUALIFICATION_C81.py --code KOD --work ../P1_KWALIFIKACJA_01/WORK --docs ../P1_KWALIFIKACJA_01/LOGI
```

Dowody źródłowe pochodzą z wydania referencyjnego uruchomionego na jednym komputerze. Historyczny pomiar C81 zawiera 14 błędnych skutków przy 288 poprawnie zweryfikowanych etykietach końcowych. W pomiarze rozkładowym C83T pełne przeliczenie wszystkich 99 żądań wymagało 99 wywołań docelowych, podczas gdy P1 potrzebował 120 w wariancie konsensusu albo 129 w wariancie aktywnym. Są to ograniczenia obecnego profilu.

## Zapis w folderze projektu na iMacu

Gotowy ZIP można przekazać programiście w całości lub rozpakować standardowym archiwizatorem. Aby odłożyć również oryginalny ZIP i zweryfikowane źródła w projekcie, uruchom z katalogu zawierającego pobrany ZIP.

```sh
python3 -I -B -S P1_DLA_PROGRAMISTY_C81_C83T_R001.zip --zapisz
```

Docelowy katalog to `~/implementacja_p1/dla_programisty/P1_C81_C83T_R001/`. Instalator porównuje też zawartość dotychczasowego `~/implementacja_p1/narzedzia/P1_C81_RECOVERY_R001_20261117/KOD/` z wzorcem 649 plików i podaje oba wyniki. Przy ponownym uruchomieniu rozpoznaje zapisaną kopię archiwum.

## Żywe dane

Uruchom kolektor w czasie kursowania obu linii. Jego wynik trafia do `~/implementacja_p1/do_odeslania/`, a Finder pokazuje utworzony ZIP.

```sh
python3 -I -B -S NARZEDZIA/P1_C83T_POBIERZ_ZTM_R002.py
```

Na macOS pliki pobiera w pierwszej kolejności systemowy `/usr/bin/curl`. Przy błędzie certyfikatu może spróbować klient Pythona z jego normalną weryfikacją. Raport podaje, który klient pobrał dane, a w razie niepowodzenia zapisuje rodzaj błędu osobno dla rozkładu i aktualizacji. Weryfikację lokalnego dekodera uruchamia opcja `--self-test`. Dodatkowy test lokalnego HTTPS znajduje się w `NARZEDZIA/TEST_HTTPS.py` i wymaga systemowego OpenSSL. Pliki protokołu i wynik wcześniejszego poprawnego eksperymentu C83T są w katalogu przykładu.
