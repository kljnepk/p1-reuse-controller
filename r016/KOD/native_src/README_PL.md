# P1 R064A — pojedyncza optymalizacja odczytu stanu rodziny

Nowa rewizja inżynierska, 20.10.2026. Oryginalne R062A i R063A pozostają bez zmian.
Nie jest nowym językiem hipotez, algorytmem uczenia, zamianą P1 na klasyczny cache,
ani deklaracją nowości patentowej. Celem jest tańsze wykonanie TEGO SAMEGO P1.

## Podstawa i hipoteza
Natywny profil R063A: JSON zajmuje 4,471/9,214 s w głównym wątku, czyli ok.
54,18%/57,94% całego profilowanego zadania MESH_1/MESH_2. Obejmuje wiele miejsc,
nie wszystkie są zbędne. Łączny czas 351 Store.get to 2,211/4,353 s i NAKŁADA SIĘ
na JSON; nie sumować go z JSON. Kod RUN_R062A przed każdym z 192 żądań odczytuje
pełny dokument rodziny tylko dla ['state']=='INITIAL'. Profiler nie mierzył
oddzielnie tego jednego miejsca; efekt poprawki musi zostać sprawdzony pomiarem.

Hipoteza funkcjonalna: nowe odczytanie state zwraca ten sam wynik z tego samego
widocznego wiersza SQLite, także po rollback, aktualizacji drugim połączeniem,
zmianie bez podbicia revision, usunięciu, uszkodzeniu, reopen i w WAL snapshot.
Hipoteza kosztowa: przy tej samej semantyce optymalizacja zmniejszy cały czas
zadania co najmniej o 10% w każdej z czterech nowych par. Niezaliczenie tego
progu NIE unieważnia poprawnie wykonanego pomiaru i nie jest pretekstem do retry.

## Jedyna optymalizacja
Stare: store.get('branches',bid)['state'].
Nowe: store.branch_state(bid).

Nowy accessor ZA KAŻDYM RAZEM odczytuje pełny data_json tym samym SELECT i tym
samym połączeniem SQLite. Jeżeli tekst jest dokładnie identyczny z poprzednim,
może zwrócić zapamiętany niemutowalny napis state bez ponownego budowania całego
obiektu Pythona. Porównywane są pełne napisy, nie same hashe ani rewizje. Gdy
tekst się zmieni, parsujemy go zwykłym json.loads; niezgodności i błędy nie są
maskowane. Nie usuwamy SQL odczytów ani trwałych zapisów. Czytany jest widok
transakcji, nie obietnica "zawsze najnowszej wartości" ponad semantyką SQLite.

Cache jest prywatny dla instancji Store, ma do 8 wpisów i 8 000 000 znaków tekstu
(tekst Unicode może zajmować do ok. czterech bajtów na znak plus narzut).
Nie cache'ujemy obiektów mutowalnych jako state; nietypowy typ stosuje świeży
odczyt. Zbyt duży dokument jest normalnie parsowany, bez utrwalania w cache.
Cache startuje pusty w każdym procesie. To standardowa memoizacja projekcji,
nie propozycja nowego patentu.

## Zachowanie rdzenia
25 plików frozen z R062A są bajtowo zachowane i porównane z SOURCE obu natywnych
wyników R062A/R063A. Controller, model H, origin, 192 wejścia, źródła E1/EA,
checkpointy, próby, walidacja, późniejsze audyty, zapis i wycofywanie klas nie
są zmieniane. Zmieniona jest wyłącznie realizacja odczytu state w sterowniku
polityki audytu. Nadal jest wymagany audyt początkowych klas.

Runner OPT dostaje wywołanie instalacji nowego accessor oraz jedno zastąpienie
odczytu. Odwrócenie dokładnie tych dwóch zmian daje identyczne AST starego
RUN_R062A. Store dziedziczy bez nadpisania get/all/put/tx/emit/snapshot/metody
checkpointów/close. Wszelkie zapisy i schematy SQLite pozostają identyczne.
Synchronous=FULL pozostaje zachowane. Nie deklarujemy automatycznej integracji
oddzielnych rozszerzeń LAN R056A ani poprawności dowolnych zewnętrznych zmian.

## Plan i koszty
8 nowych zimnych ramion, tylko P1_SINGLE, bez profilera:
MESH_1 para1 BASE→OPT; MESH_2 para1 OPT→BASE;
MESH_1 para2 OPT→BASE; MESH_2 para2 BASE→OPT.
Każde ramię jest nowym procesem z pustym stanem, 2 rzeczywistymi źródłami i
192 żądaniami. Do czasu OPT wliczana jest instalacja accessor i budowa cache.
Surowe logowanie i cała dotychczasowa trwałość są nadal w czasie zadania.
Końcowe eksporty, zatrzymywanie usług i odrębny audyt są poza czasem zadania,
tak samo jak w bazowym R062A; zapisujemy także czas całego procesu.

Przy identycznych decyzjach łącznie 6720 HTTP, 968 origin; 582 checkpointy i
17 prób selekcji na ramię. Powtórki są testem sparowanym tej optymalizacji, nie
nowymi niezależnymi zadaniami. Cztery pary nie ustanawiają istotności statystycznej.
Nie porównujemy czasów z profilem R063A i nie ogłaszamy przewagi nad version-space,
exact cache lub certyfikowanym solverem: te konkurencyjne ramiona nie są tutaj
ponownie mierzone. R062A pozostaje ujemnym wynikiem porównania tamtej wersji.

## Audyt
24 kontrole accessor na tymczasowych bazach, bez HTTP; także nowy proces reopen.
Porównanie każdej odpowiedzi i każdego HTTP (bez czasów i losowego portu) z
przypiętym R063A oraz R062A. Pełne tabele klas, rodzin, cykli, wykonań, checkpointów
oraz zdarzenia są porównywane semantycznie z R063A: normalizujemy wyłącznie losowe
identyfikatory checkpointów i zależnych par do jednoznacznych źródeł/stadiów.
Kolumny czasu utworzenia SQLite są wyłączone. Nie wycinamy żadnego pola JSON.
Osobny dawny audytor odtwarza całą pętlę i sprawdza wszystkie certyfikaty origin
oraz odpowiedzi. Nie importuje kontrolera ani nowego accessor. Osobny kod nie
oznacza niezależnego zespołu badawczego.

Status: PASS_SEMANTIC_EQUIVALENCE_STATE_READ_OPT_PILOT oznacza prawidłowy test
równoważności i pomiar. Osobny wynik CANDIDATE_FASTER_VS_SAME_P1 wymaga całego
progu 10% w każdej parze. NO_CONSISTENT_TEN_PERCENT_GAIN_VS_SAME_P1 jest normalnym
wynikiem ujemnym optymalizacji. W żadnym przypadku nie jest to automatyczny
werdykt o przewadze całego P1 nad najlepszą alternatywą.

## Uruchomienie i ochrona danych
Jedna paczka do Downloads, jeden blok na iMacu. Bez instalowania bibliotek,
SSH, Grid2Op, ruchu poza 127.0.0.1 i zmian sieci. Nie zmienia innych projektów.
Uruchomić bez równoległych ciężkich eksperymentów. Limit 150 s/ramię, 900 s na
cały plan, 45 s selftest, 240 s audyt; pakowanie po nich. Wymagane 1,5 GB wolnego.
Wszystkie pliki trafiają pod nowy ID w eksperymenty/wyniki/do_odeslania/narzedzia.
Istniejący ślad uruchomienia blokuje nadpisanie/retry. Przy błędzie zapisujemy
częściowy wynik i komunikat, zamykamy tylko własną grupę procesów. Finder wskaże
nowy ZIP. Przesłać ZIP i Terminal. Nie ponawiać samodzielnie.

## Zewnętrzne podstawy techniczne
https://www.sqlite.org/isolation.html — widoczność zmian i snapshoty; odczyt 20.10.2026.
https://docs.python.org/3.10/library/json.html — parsowanie dokumentu do obiektu Python.
Wybór poprawki, jej implementacja i wyniki są naszymi badaniami, nie twierdzeniami
powyższych dokumentacji o P1. Nie instalujemy/aktualizujemy Pythona z powodu banera
na stronie dokumentacji. Nie prowadzono nowego badania patentowego tej optymalizacji.
