# P1 na rozkładzie poznańskich tramwajów

**C83T R001, 18 listopada 2026.** Pełny sterownik C81 sam wywnioskował zależność między chwilą gotowości pasażera a czasem dojścia na przystanek. Naprawa zadziałała przy późniejszym zapytaniu. Następne zapytanie ujawniło błąd zakresu jej stosowania. Oba profile P1 wydały więcej wywołań programu niż bezpośrednie obliczenie wszystkich 99 odpowiedzi. Przewaga całego P1 pozostaje niewykazana.

## Co faktycznie zmierzono

Sprawdzane pytanie brzmi „Czy mogę wsiąść na Miłostowie do ósemki, przesiąść się na Rondzie Śródka do szóstki i dotrzeć na Rondo Rataje do 08:20?”. Warianty obejmują różną godzinę gotowości, dojście oraz wymaganą rezerwę na przesiadkę. Przed uruchomieniem ustalono 99 pytań obejmujących po 45 różnych kombinacji w niedzielę 15 i w poniedziałek 16 listopada 2026 r., z dodatkowymi sondami i powtórzeniami. Pytania są eksperymentalne. Czasy kursów pochodzą z czterech publicznych tablic przystankowych ZTM.

To zadanie opisuje wykonalność określonego połączenia dwóch linii. Dla osoby wybierającej dowolną trasę znaczenie ma również bezpośredni tramwaj nr 6 z Miłostowa. W badanym oknie zestawiono regularne kursy według kolejności na przystankach. Tablice podają godziny rozkładowe i nie zawierają identyfikatora konkretnego kursu ani obserwacji rzeczywistego przyjazdu. Pełny rozkład sieci nie jest potrzebny do tak zdefiniowanego pytania.

Surowe liczby są w SNAPSHOT.json, a kolejność zapytań w REQUESTS.json. Czas na przystanku przyjęto jako czas dostępności pojazdu. Dane drugiego dnia były znane przy projektowaniu. Obie daty należą do tej samej próby rozwojowej. Po zmianie dnia sześć z 45 porównywalnych kombinacji zmieniło prawidłową odpowiedź z „nie” na „tak”. Zmianę kalendarza usługi wykonano między żądaniami, gdy reguła P1 była już wyłączona.

## Co zrobił pełny P1

1. Własny proces sterownika i trzy osobne lokalne usługi uruchomiono od zera. Pierwsze rzeczywiste wykonanie dało „tak”. Usługa zachowała dwa punkty odtworzenia. Początkowy warunek G1 dopuszczał jedną przesiadkę. Sterownik nie otrzymał tablic, gotowego warunku zdążenia ani wyliczonych odpowiedzi.
2. Dla drugiej sondy sterownik użył „tak”. Niezależne od tego użycia wykonanie usługi wykazało „nie”. Sterownik zarejestrował błędny skutek, objął klasę kwarantanną i wyodrębnił dwa zmienione pola. W trzech fizycznych próbach odtworzył kopię stanu z drugiego checkpointu. Osobna zmiana każdego z pól dała „tak”. Wspólna zmiana dała „nie”. Pierwszych dwóch usług w tych próbach nie uruchamiano ponownie.
3. Powstało 68 kandydatów na relację. Tryb ACTIVE trzema dodatkowymi zapytaniami zmniejszył ich liczbę do 10. Wszyscy ci kandydaci wiązali oba pola. Na niedzielnych przykładach przy dwóch minutach na przesiadkę pasuje m.in. reguła „godzina gotowości plus czas dojścia najpóźniej o 08:00”. Nie ma rozstrzygnięcia o jednej uniwersalnej formule. W trybie CONSENSUS do publikacji pozostało 68 kandydatów.
4. Obie odmiany opublikowały regułę rewizji 2. Przy czterech minutach na przesiadkę pojawił się rzeczywisty, później potwierdzony rezultat jej użycia. Przy ośmiu minutach P1 po raz drugi zapisał błędne „tak”. Po sprawdzeniu odwołał oba certyfikaty tej rewizji. W obu użyciach rewizji 2 para godzina gotowości i czas dojścia była już fizycznie sprawdzona przy dwuminutowej rezerwie. Nową częścią zapytania była wartość rezerwy. Dalsze 94 pytania obsłużył przez wykonanie programu. Klasy obu usług przygotowawczych pozostały aktywne.

Niedzielny przykład rozstrzyga się bez modelu. Ósemka jechała według tablic od 08:00 do 08:07. Szóstka odjeżdżała o 08:14 i miała być na Rondzie Rataje o 08:19. Można zaplanować przesiadkę z rezerwą czterech minut. Przy rezerwie ośmiu minut pasażer byłby gotowy o 08:15, minutę po odjeździe. Ogólny siedmiominutowy odstęp pokazywany na schemacie trasy szóstki dałby dla końca tego odcinka inną godzinę niż niedzielna tablica przystankowa.

## Gdzie pojawił się błąd

W pierwszej konfiguracji pole czasu na przesiadkę celowo utrzymywaliśmy w walidacji reprezentatywnej na poziomie 2 minut. Pole miało faktyczne znaczenie w programie przewozowym. Certyfikat dopuszczał od 2 do 8 minut. Decyzja o utrzymaniu pola na stałym poziomie należała do projektu tej próby. Osiem minut obaliło wszystkie hipotezy z dotychczasowej rodziny. Wyłączenie takiej gałęzi jest przewidzianym zachowaniem P1. W tej próbie rodzina nie umiała samodzielnie odkryć nowej zależności od rezerwy ani wznowić obsługi tą regułą.

Po obejrzeniu wyniku powtórzono oba przebiegi. Zmieniono jedno ustawienie, umożliwiając sprawdzanie wszystkich trzech wartości rezerwy. Już podczas walidacji kandydaci odpadli, więc nie było certyfikatu potomnego ani drugiego błędnego skutku. Pierwotny błąd uruchamiający diagnozę nadal wystąpił. Jest to kontrola wyjaśniająca na tych samych danych. Porównuje skutki wyboru zakresu walidacji w tej implementacji.

## Pomiar od zimnego startu

Wszystkie metody otrzymały identyczny strumień zapytań i zapisały decyzje we wspólnym formacie. Osobny program wyliczył wszystkie dopuszczalne pary kursów i porównał 99 odpowiedzi każdej metody, a także odpowiedzi z wewnętrznych wywołań usługi. Audyt strumienia przeszedł 1279 par odcinków. Oddzielnie sprawdzono rzeczywiste efekty w bazach odbiorców, podpisane w przebiegu pokwitowania, źródła prób oraz liczniki HTTP. Dane pomiaru zawiera RESULT.json. Po zbudowaniu pakietu ponowiono wszystkie osiem przebiegów od zera. Powtórzenie dało te same odpowiedzi, błędy i liczniki wywołań.

| Metoda | Poprawne odpowiedzi końcowe | Wywołania usługi docelowej | Wszystkie lokalne HTTP¹ | Błędne wcześniejsze skutki |
|---|---:|---:|---:|---:|
| Każde zapytanie liczone od początku | 99/99 | 99 | 298 | 0 |
| Pamięć dokładnych odpowiedzi z podziałem na daty | 99/99 | 90 | 271 | 0 |
| Pamięć wykorzystująca monotoniczność | 99/99 | 31 | 94 | 0 |
| Indeks rozkładowy z aktualizacją danych | 99/99 | 0 zewnętrznych² | 0 | 0 |
| Pełny P1, CONSENSUS | 99/99 | 120 | 378 | 2 |
| Pełny P1, ACTIVE | 99/99 | 129 | 411 | 2 |
| Kontrola P1, CONSENSUS, wszystkie rezerwy | 99/99 | 108 | 334 | 1 |
| Kontrola P1, ACTIVE, wszystkie rezerwy | 99/99 | 111 | 349 | 1 |

¹ Wraz z przygotowaniem, sprawdzeniami kontekstu, wysłaniem skutku i jednym administracyjnym przełączeniem daty. Każde wywołanie pochodzi z rzeczywistego lokalnego dziennika usługi. Dni i warianty powtarzają te same pytania, dlatego błędów z różnych wierszy nie sumujemy. W pierwszej konfiguracji P1 97 ze 99 żądań przeszło bez błędnego skutku, 2 jawnie odnotowały sprzeczność. Brak automatycznej kompensacji.

² Indeks zna surowy rozkład i reguły zadania. Przeczytał 13 rekordów wejściowych w dwóch wersjach, wykonał 16 wstawień i usunięć, wyliczył 6 granic dla kombinacji daty z rezerwą i obsłużył 99 odczytów. Publiczny rozkład jest dostępny także twórcy P1, ale nie przekazano go kontrolerowi. Wariant monotoniczny miał dostęp do tej samej usługi co P1 i nie czytał tablic. Miał dodatkową wiedzę dziedzinową, że późniejsza gotowość i dłuższy wymagany czas nie mogą ułatwić przesiadki. Dziewięć odpowiedzi powtórzył dokładnie, 59 wywnioskował z porządku czasów.

Pełne przeliczenie stanowi porównanie przy świeżym fizycznym potwierdzeniu każdego pytania. Pamięci i indeks odpowiadają na to samo pytanie użytkowe. Dla wyników wyprowadzonych lokalnie nie dostarczają nowego pokwitowania uruchomienia usługi. Nie porównujemy czasu ściennego poszczególnych procesów. P1 wznawiano przez jego CLI dla każdego żądania, a część przebiegów uruchomiono współbieżnie. Wyniki czasowe pojedynczych uruchomień w RUN.json mają charakter techniczny.

## Co zaliczamy

Przebieg pokazał w jednej historii rzeczywiste użycie starego wyniku, wykrycie sprzeczności, diagnozę przez dozwolone podstawienia, walidację relacji wielopolowej, późniejsze użycie i unieważnienie. Ujawnił zarówno działającą zdolność do miejscowej diagnozy, jak i granicę tej diagnozy. Z porównania nie wynika przewaga poznawcza nad każdym innym algorytmem uczącym się z zapytań. W trzech osobnych próbach kwalifikacyjnych tej wersji wykonano odtworzenie z wcześniejszego checkpointu, odmowę przy utracie obu checkpointów oraz zmianę rozkładu i restart procesu w trakcie naprawy. W ostatniej próbie walidacja wykryła nowy kontekst i powstrzymała publikację. Główny pomiar przełączył dobę po wyłączeniu gałęzi. Zachowanie skutecznej reguły na nowy dzień pozostaje niepotwierdzone. Nowe próby nie stanowią ponownego odbioru wszystkich 24 wymagań C79.

Sterownik, harmonogram, syntezator, warunki publikacji i audytu mają oryginalny kod. Usłudze docelowej nadano zadanie rozkładowe, a w warstwie transportowej zmieniono sumę kontrolną tej konkretnej wersji usługi. Wszystkie 649 plików źródłowych porównano bajt po bajcie z natywnym ZIP-em C81. Dwa zmienione pliki znajdują się w osobnej kopii wykonawczej. Kod transakcji końcowej i obsługi HTTP zachował identyczne drzewo składni. Wcześniejszy wynik na 288 syntetycznych żądaniach, w tym 14 nieprawidłowych skutków, jest odrębnym wynikiem.

## Następna decyzja

Proponuję teraz zebrać jeden krótki odcinek rzeczywistych aktualizacji. Do tego służy P1_C83T_POBIERZ_ZTM.py. Podejmuje próbę pobrania rozkładu i czterech kolejnych migawek w odstępach minutowych. Sprawdza czas feedu, identyfikatory kursów, aktywność kalendarza i dopasowanie prognoz do przystanków. Jeśli źródło nie dostarczy aktualizacji dla badanych linii, zapisuje przyczynę. Domyślnie zapis trafia do katalogu implementacja_p1/do_odeslania i zostaje wskazany w Finderze. Do odtworzenia obecnych 99 odpowiedzi internet jest zbędny.

Zapis pozwoli ocenić, czy rzeczywista zmiana prognozy potrafi zmienić wykonalność przesiadki. Taką zmianę oceniamy na wszystkich kolejnych migawkach objętych wcześniej ustalonym oknem, włącznie ze zmianami nieistotnymi dla decyzji. Przy kwalifikacji kolejnego okresu trzeba zamrozić strumień przed próbą, mierzyć odpowiedzi przy tym samym budżecie i porównać również diagnozę P1 ze zwykłym uczącym się modelem. Gdy indeks nadal wystarcza, dodatnią wartość P1 warto badać przy diagnozie usługi, której reguły zależności są niepełne po stronie klienta. Pierwszą zdolnością do zmierzenia będzie wskazanie, które pola zmieniły wynik i gdzie kończy się zakres naprawionej reguły.

Źródło na żywo i binarny rozkład zwróciły HTTP 403 przy próbie wykonanej w środowisku tego pomiaru. Test lokalny kolektora obejmuje rozkodowanie przykładowego komunikatu, zgodność kursu i przystanku oraz wykrywanie starej informacji. Świeże dane z Poznania wymagają rzeczywistego pobrania.

## Źródła

- Godziny pierwszego odcinka na początku i końcu. [ZTM, Miłostowo, linia 8](https://www.ztm.poznan.pl/rozklad-jazdy/?data=20261114&kierunek=1&linia=8&przystanek=150) · [ZTM, Rondo Śródka, linia 8](https://www.ztm.poznan.pl/rozklad-jazdy/?data=20261114&kierunek=1&linia=8&przystanek=137)
- Godziny drugiego odcinka na początku i końcu. [ZTM, Rondo Śródka, linia 6](https://www.ztm.poznan.pl/rozklad-jazdy/?data=20261114&kierunek=0&linia=6&przystanek=137) · [ZTM, Rondo Rataje, linia 6](https://www.ztm.poznan.pl/rozklad-jazdy/?data=20261114&kierunek=0&linia=6&przystanek=155)
- Publikacja plików i znaczenie pól czasu. [Oficjalne rozkłady GTFS](https://www.ztm.poznan.pl/otwarte-dane/gtfsfiles/) · [Oficjalne aktualizacje ZTM](https://www.ztm.poznan.pl/otwarte-dane/gtfs-rt/) · [GTFS Realtime](https://gtfs.org/documentation/realtime/reference/)
