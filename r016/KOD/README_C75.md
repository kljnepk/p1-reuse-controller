# C75 — nowe zamrożone wejścia, bez zmiany silnika

C74 odebrano z iMaca: SHA-256 2028280de134dd1374f3a81902aa37b71a54695eab8a6d26cd8cefeb911741d0, manifest 1754 pozycji, 542 pliki kodu i zasobów. C75 zachowuje wszystkie te pliki bajt w bajt.

Przed losowaniem zamrożono silnik, generator, protokół, runner, audyt i instalator. Wylosowano dokładnie trzy 192-bitowe ziarna bez selekcji. Każde daje cztery nowe światy (2, 3, 4 współrzędne oraz dodatkowy warunek poza językiem), każdy z 24 żądaniami. To replikacja na nowym wejściu tego samego generatora, nie prywatny benchmark ani rzeczywiste zastosowanie.

Pięć wariantów: pełny P1 C73, pełny P1 C74, C74 z ograniczonym językiem hipotez, pełne wykonanie, pamięć dokładnych powtórzeń. Razem 60 uruchomień, po 288 żądań na wariant. Kolejność pary C73/C74 jest naprzemienna; pomiary wykonuje się kolejno. Limit klienta pozostaje 180 sekund. Pełna zgodność dotyczy zachowania poza ponawianymi pomiarami siatki: odpowiedzi, hipotez, certyfikatów, fizycznych wywołań pozostałych trybów i efektów. Pochodzenie i zakres przenoszonych dowodów kontroluje odrębny audyt C74.

Rachunek obejmuje inicjalizację, diagnozę, kontrasty, walidację, kontrole przed i po efekcie oraz fallback. Błędne początkowe i późniejsze efekty są liczone. Końcowa poprawna odpowiedź nie kasuje wcześniejszego błędu. Baselines FULL/EXACT zwracają etykiety, nie realizują pełnego trwałego protokołu P1. Nie należy traktować porównania jako równoważności funkcjonalnej całych systemów.

PASS oznacza kompletność, poprawność końcowych etykiet, zgodność zachowania par oraz poprawny audyt. Nie wymaga korzystnego wyniku kosztowego. Brak ukończenia, błąd końcowy lub naruszenie zgodności blokuje odbiór. Nie ma nowej serii SIGKILL: silnik nie zmienia się; ponowiono audyty 20 zapisanych awarii C74. Nowe 16 falsyfikacji dotyczy protokołu i pomiaru C75.

Instalator wymaga oryginalnego wyniku C74 w ~/implementacja_p1/do_odeslania. Tworzy nowy katalog P1_R070C77_C75_FRESH_INPUTS_R001_20261116 i nie nadpisuje poprzednich etapów. W razie błędu zapisuje STOP.zip z dowodami. Wynikowy ZIP jest otwierany w Finderze. Próba może potrwać kilkanaście do kilkudziesięciu minut, zależnie od komputera i przypadków.

Dalszy krok po tej replikacji: wybór rzeczywistego obciążenia z kosztem wykonania i wymaganiami wobec efektów oraz ocena opłacalności monitorowania. Trzy ziarna nie wystarczają do ogólnego twierdzenia statystycznego. Nie obiecuje się przewagi ani liczby zmian potrzebnych do jej osiągnięcia.
