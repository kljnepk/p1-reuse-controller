# P1 C71 — ciągła praca na nowym schemacie

Wydanie R001 z 15 listopada 2026. Podstawa: natywny wynik C70 R002 na Darwin, SHA256 `9b33ae93f82db4a8388c0d28455036c00060b36a410b5681faaa66c3403a89df`. Zweryfikowano 1198 pozycji manifestu i ponowiono oba audyty. Wszystkie 482 pliki tej podstawy pozostają niezmienione. Nowe pliki są instalowane w osobnym etapie.

## Co wykonuje nowa ścieżka

Jeden nowy kontroler C71 działa w dwóch ciągłych scenariuszach na różnych schematach. Zachowuje oryginalne E1, wynik Y1 oraz checkpointy. Błąd pierwszego użycia uruchamia 15 rzeczywistych prób podstawień czterech różnic. Rodzina hipotez powstaje z fizycznych obserwacji w zadeklarowanym języku. Polityka CONSENSUS zachowuje wiele zgodnych z obserwacjami hipotez, waliduje punkty ich jednomyślności i dopuszcza ponowne użycie tylko w ich wspólnym zakresie. Rozbieżność kieruje do rzeczywistego wykonania. Jego wynik eliminuje hipotezy, odwołuje poprzednie certyfikaty i anuluje rzeczywiste niewysłane operacje w tej samej transakcji, przed publikacją nowej rewizji.

Kolejne rewizje używają tych samych zapisanych usług i oryginalnego E1. Nie rekonstruujemy nowego źródła pod wynik. Przy rozszerzaniu zakresu klas nadal używana jest wyłącznie obserwacyjna podstawa uprawnień. Kontroler nie otrzymuje prywatnej reguły węzła.

Scenariusz LATE_EMPTY: rodzina 5 hipotez przechodzi do 4. Po nowej rewizji wykonywane są dwa poprawne efekty potomne. Następne żądanie ujawnia późny kontrprzykład: wynik został już użyty i zachowany, a fizyczna kontrola daje inną odpowiedź. Dwie następne niewysłane operacje zostają anulowane. Wszystkie pozostałe hipotezy są obalone, więc maszyna przechodzi do zwykłego wykonania. Jeden błędny historyczny efekt pozostaje jawny w dowodach. Nie jest wymazywany ani zaliczany jako poprawna prognoza.

Scenariusz SAME_LABEL_CONTEXT: rodzina 10 hipotez przechodzi do 8. Po kolejnej rewizji i dwóch poprawnych efektach usługa zmienia identyfikator generacji. Jej reguła i odpowiedź kontrolna pozostają takie same. Fizycznie otrzymana nowa generacja wystarcza do unieważnienia starego uprawnienia, anulowania dwóch niewysłanych operacji i przejścia do zwykłego wykonania, mimo że H jest niepuste.

W każdym scenariuszu są łącznie cztery anulowania i siedem rzeczywistych SIGKILL. Wymuszone przerwania obejmują zapis próby, odebrany wynik rozbieżności, atomowe zawężenie i anulowanie, zdalny commit, a następnie odpowiednie granice późnej kontroli albo zmiany kontekstu. Usługi robocze startują raz. Zdalny efekt o niepewnym stanie jest najpierw uzgadniany; nie anuluje się go jak niewysłanego zamiaru.

## Testy i dowody

* Dwa nowe scenariusze: 30 prób podzbiorów, 14 SIGKILL, 8 rzeczywistych anulowań, 5 zachowanych efektów potomnych, w tym 1 wykryty błędny efekt w kontrolowanym teście późnej sprzeczności.
* 43 nowe bramki wykonawcze działają na kopiach rzeczywistych baz zatrzymanych przed zmianą stanu. Odrzucenie wadliwej operacji ma pozostawić bazę bez dalszych zmian. Sieć jest w tych testach blokowana.
* 80 nowych falsyfikacji jest odrzucanych; 31 ma przeliczone skróty, podpisy lub łańcuch zdarzeń. Audyt odtwarza matematykę H, powiązania źródeł, certyfikaty, fizyczne odpowiedzi, anulowania i efekty bez importowania kontrolera, schematu, syntezatora ani usługi.
* Pełna regresja C70 przechodzi przez wspólny punkt wejścia C71: 18 scenariuszy, 27 SIGKILL, 30 efektów, 7 wcześniejszych anulowań; 136 bramek referencyjnych, 40 bramek schematu, 42 kontrole rdzenia i 382 falsyfikacje.
* Suma wydania: 20 scenariuszy, 41 SIGKILL, 35 zachowanych efektów, 15 anulowań; 462 odrzucone falsyfikacje, z czego 128 ponownie opatrzonych skrótami/podpisami. Liczniki efektów obejmują historię testów, nie wszystkie poprawne przewidywania.

Stare profile zachowują swoje klasy kontrolerów pod wspólnym punktem wejścia. Dwa nowe ciągłe scenariusze wykonuje ta sama klasa C71. Nie utożsamiamy wspólnego punktu wejścia z jednym identycznym kodem wszystkich starszych profili.

## Znaczenie i granice

Zachowana jest logika P1: ponowne użycie konkretnego zapisanego wyniku, fizyczny kontrast, interwencje w oryginalnym stanie, lokalna zmiana warunku, ciąg dalszy pracy i jawne wycofanie uprawnienia po nowej wiedzy. Skończony język hipotez jest deklarowany, a nie przekazywany jako gotowa poprawna reguła.

Prywatna reguła jest stała przez cały scenariusz. LATE_EMPTY zawiera warunek na pomocniczym polu, niewidoczny w reprezentatywnych obserwacjach pierwszej diagnozy. To celowy jawny test ograniczeń empirycznego zakresu, nie tajny benchmark. Dane usług pozostają dostępne audytowi po przebiegu; kontroler chroni blokada odczytu i wykonania kodu usługi w Pythonie, nie izolacja systemowa przed złośliwym programem.

Po pustym H nie deklarujemy samoczynnego wymyślenia dowolnego nowego języka. Po zmianie generacji nie deklarujemy automatycznej migracji i przywrócenia uprawnień. W obu przypadkach zwykłe fizyczne wykonanie jest świadomym wynikiem. Zmiana generacji nie jest migracją kodu ani zmianą hosta. Nie wykazaliśmy jeszcze przewagi kosztowej.

Wcześniejszy odbiór referencyjny P1 1–15 pozostaje ważny w swoim zakresie. C71 przenosi wspólny cykl wielu hipotez, następnej rewizji, kolejki, późnej sprzeczności i unieważnienia uprawnień po zmianie kontekstu na dwa nowe schematy. To zamknięcie określonego bloku integracji, nie dowód uniwersalnej kompletności.

## Co dalej

Po natywnym odbiorze C71 pozostaje większy blok prób na nowych zadaniach i pomiaru użyteczności: schematy i reguły niewykorzystywane do dopasowywania kodu, pełny koszt diagnozy/walidacji/odmów, porównanie ze zwykłym wykonaniem oraz ablacje składników P1. Następnie odbiór rozszerzonej macierzy wymagań. Wynik pomiarów może wskazać konkretne dalsze poprawki; liczba następnych paczek nie jest z góry znana.

## Uruchomienie

Pobierz `P1_C71_JEDEN_PLIK_R001_20261115.sh` i uruchom z przypiętym SHA. Potrzebny jest wskazany natywny ZIP C70 R002 w `~/implementacja_p1/do_odeslania` i Python co najmniej 3.10. Nowy etap to `~/implementacja_p1/narzedzia/P1_R070C73_C71_CONTINUOUS_SCHEMA_R001_20261115`. Wynik trafi do `do_odeslania`; skrypt pokaże go w Finderze. Weryfikacja Linux i wykonanie Darwin są odrębnie oznaczone.
