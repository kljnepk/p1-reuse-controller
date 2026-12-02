# C74 — wykorzystanie wcześniej opłaconej walidacji

C73 na iMacu: 16/16 wariantów ukończonych; P1 96/96 końcowych odpowiedzi poprawnych; 961 obliczeń TARGET, 2972 żądania HTTP. Odbiór archiwum: SHA-256 0d77a546a3005d8b2e6230925e0e141a8d61b98fe00a9a225b6ffbc88a3349d6, manifest 1688/1688, 521 plików źródłowych/zasobów. C73 poprawił narzut osłony CPU, bez redukcji wywołań fizycznych.

## Co zmienia C74

Kiedy płatne rozstrzygnięcie zawęża rodzinę hipotez H, nowa rewizja może wykorzystać fizyczny pomiar punktu siatki z zakończonej, wcześniej zatwierdzonej naprawy. Warunki: ten sam oryginalny E1, identyczne współrzędne, zachowana generacja wszystkich trzech usług, niepuste zawężenie H, zgodność etykiety z całą aktualną rodziną, niezmieniony zapis źródłowy i dziedziczenie pomiaru w dowodach rodziny.

Nowy rejestr c74_reused_checks zapisuje odwołanie do oryginalnego płatnego pomiaru. Nie tworzy fikcyjnej nowej odpowiedzi usługi. Wszystkie nowe punkty nadal są mierzone fizycznie. Każda rewizja nadal wymaga dwóch świeżych pomiarów ALLOW/DENY. Odkrywanie relacji, interwencje na podzbiorach, rozstrzyganie sporów, monitor przed użyciem, kontrola po efekcie i protokół trwałych efektów pozostają dziedziczone.

Statusy usług są pobierane na początku walidacji po każdym uruchomieniu kontrolera oraz przed publikacją i certyfikacją. Są liczone w całkowitym koszcie HTTP. Zmiana generacji w czasie walidacji wyłącza ponowne użycie, zachowując niepustą H jako historię. Nie jest oznaczana jako wyczerpanie hipotez. Świeży monitor przed późniejszym użyciem zachowuje wcześniejszą kontrolę generacji.

## Wierność logice i granice

C74 nie dostarcza uczącemu ukrytej reguły, nazw nowych rozwiązań ani oczekiwanych współczynników. Nadal uczy z fizycznych kontrastów w jawnie zadanym skończonym języku relacji. Zmieniono koszt walidacji; całe wnioskowanie i wyniki poza powtarzanymi pomiarami siatki są porównywane z natywnym C73. Jest to test operacyjnej wierności, nie twierdzenie o nowości naukowej lub zgodności ze wszystkimi możliwymi interpretacjami P1.

Założenie ponownego użycia: usługa uczciwie oznacza zmianę semantyki nową generacją. Równość statusów nie dowodzi stacjonarności dowolnego zewnętrznego świata. Certyfikaty są empiryczne, dopuszczają późniejsze kontrprzykłady. Cztery błędne początkowe efekty w pomiarze oraz późny błąd w teście cyklu życia pozostają ujawnione. Poprawne końcowe odpowiedzi nie oznaczają braku wcześniejszych błędnych efektów.

## Testy i zakres wydania

- Niezmieniony test C72: cztery publicznie wygenerowane światy, po 24 zadania, P1/P1_RESTRICTED/FULL/EXACT. Ten sam limit 180 s na klienta.
- Niezależny audyt wszystkich fizycznych kosztów, pochodzenia przeniesionych obserwacji, pełnego pokrycia siatki i certyfikatów.
- Dwa dotychczasowe scenariusze ciągłego działania: 16 rzeczywistych SIGKILL, w tym dwa nowe po trwałym zapisaniu odwołania.
- Dodatkowy scenariusz: zmiana generacji usługi po przerwanym zapisie odwołania; 4 SIGKILL, odmowa certyfikacji rewizji 3, fizyczny fallback.
- 870 odziedziczonych sprawdzeń osłony, 43 dotychczasowe bramki wykonania, 32 sprawdzenia warunków ponownego wykorzystania dowodów.
- 122 falsyfikacje: 26 rachunku kosztów, 80 cyklu życia, 16 nowego rejestru dowodów (w tym 9 ponownie zahaszowanych).

Nie jest to prywatny zewnętrzny benchmark, izolacja systemowa ani dowód przewagi nad FULL/EXACT. Bazowe metody zwracają etykiety i nie realizują pełnego protokołu trwałych efektów P1. Wynik lokalny Linux trzeba potwierdzić na iMacu. 521 poprzednich plików zostaje zachowanych bajt w bajt, w oddzielnym nowym wydaniu.

## Uruchomienie

Pobierz P1_C74_JEDEN_PLIK_R001_20261115.sh do Downloads i użyj polecenia z odpowiedzi. Instalator wymaga oryginalnego archiwum wynikowego C73 w ~/implementacja_p1/do_odeslania. Nie nadpisuje wcześniejszych wydań. Udane wykonanie tworzy P1_R070C76_C74_GRID_EVIDENCE_R001_20261115_WYNIKI.zip i otwiera jego położenie w Finderze. W przypadku błędu zapisuje osobne STOP.zip.

## Dalsza praca

Po odbiorze natywnym: zamrozić implementację i sprawdzić nowe, niewykorzystane do poprawki światy; następnie sprawdzić rzeczywiste obciążenie oraz sens kosztowy monitorowania i wielkości certyfikowanych zakresów. Nie usuwać kontroli ani nie zwiększać pobłażliwości testu tylko po to, żeby osiągnąć przewagę. Liczba dalszych poprawek zależy od tych wyników; na obecnym etapie nie ma podstaw do obiecywania konkretnej daty lub liczby wersji do przewagi.
