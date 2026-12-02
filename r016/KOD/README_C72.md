# C72: pomiar pełnego kosztu zamrożonego C71

C71 odebrano na Darwin na podstawie oryginalnego ZIP o SHA256 `c9ad17c273c866526bf68f773346a91dc0ac3f0202a40f1443f30d942e7cd5de`. Manifest 1308 pozycji; 495 plików źródłowych. C72 nie zmienia żadnego z nich. To etap pomiarowy, a nie kolejna deklaracja pełnego P1 lub przewagi.

Kolejność: utrwalenie 495 SHA → świeży losowy seed → cztery światy → uruchomienie wszystkich wariantów → niezależny audyt danych fizycznych. Seed i wszystkie światy zostają w wydaniu. Nie wybierano korzystnych światów. Główny silnik pochodzi z C71 i nie został dostrojony po zobaczeniu pomiaru. Generator i język pozostają jednak w znanej, skończonej rodzinie liniowej; nie jest to test prywatny ani benchmark zewnętrzny.

W każdym świecie identyczne 24 wejścia: dopasowanie E1, kontrprzykład E2, 16 nowych współrzędnych i 6 dokładnych powtórzeń. Światy mają 2, 3, 4 i 4 składniki; czwarty dodatkowy warunek na pomocniczym polu. Nowe nazwy, przesunięcia, skale, współczynniki i kodowania przewodowe.

Warianty: pełny C71; ten sam C71 z `max_linear_terms=1`; fizyczne wykonanie FULL; dokładna pamięć EXACT związana ze stanem wszystkich trzech usług. EXACT płaci trzy statusy na każde żądanie. FULL i EXACT porównują obliczanie etykiet, nie realizują trwałego protokołu dostarczania skutków P1.

Koszt obejmuje inicjalizację, diagnozę, generowanie i walidację, kontrole przed oraz po skutku, fallback, HTTP oraz CPU zakończonych procesów potomnych. Czas obejmuje startup i lokalną komunikację. Awaria klienta lub limit 180 s to zachowany wynik nieukończonego wariantu; nie obniża uczciwie kosztu za cały strumień. Brak ponownego strojenia budżetu po poznaniu wyniku.

Audyt C72 importuje wyłącznie bibliotekę standardową. Sprawdza podpisane źródła, ich zgodność z wywołaniami HTTP, rzeczywistą regułę TARGET offline, dane wejściowe, wiązania generacji pamięci dokładnej, każdy zwrócony wynik, trwałe skutki oraz całkowity koszt. Błąd przewidywania jest liczbą w raporcie, nie powodem usunięcia obserwacji. Testy negatywne obejmują pominięcie kosztów, usunięcie danych, fałszywe źródła i etykietę z ponownie policzonym HMAC.

Instalator sprawdza oryginalny wynik C71, ponawia trzy audyty zachowanych danych C71/C70/C6Z, uruchamia C72 i audyt pomiaru, a następnie testy fałszowania rachunku. Nie przypisuje C72 odziedziczonych 41 SIGKILL jako nowych prób. Nie zmienia istniejących katalogów, a powtórne uruchomienie odmawia nadpisania. Wynik pojawia się w `do_odeslania`; Finder wskazuje ZIP.

Ograniczenia: pojedynczy host, syntetyczne zadania, skończony język, empiryczne certyfikaty, Python guard bez izolacji OS. Nowe dane są oddzielone od interfejsu silnika, ale brak twierdzenia o zabezpieczeniu całego systemu przed odczytem prywatnej polityki przez złośliwy kod. Przewaga kosztowa oraz użyteczność zewnętrzna pozostają osobnymi pytaniami.
