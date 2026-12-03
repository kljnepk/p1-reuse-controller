# P1 R016. Świeży odczyt w zakresie aktywnej reguły

## Zakres zmiany

W R015 klient trzy razy odczytał nową wartość 95 dla tego samego argumentu 94.000. Działo się to w trybie kontroli okresowej wewnątrz zakresu reguły, która nadal przewidywała 94. Stanowisko zachowuje oryginalny ZIP R015 z iMaca oraz kod potrzebny do ponownego zweryfikowania jego 12 bloków i 60 przebiegów.

W R016 decyzja korzysta z dotychczasowego wykonania zastępczego, które poprzednia wersja i tak wykonywała dla znanej współrzędnej. Kontroler sprawdza aktywne zezwolenie na pełną wartość, zakres i generację. Po rzeczywistym odczycie porównuje obserwacje w zgodnym kontekście. Zgodność zachowuje bieżącą regułę. Sprzeczność uruchamia zwykłą procedurę lokalnego wyłączenia i naprawy. Gdy żaden model nie wyjaśnia obserwacji, przyszłe żądania tej gałęzi trafiają do fizycznego węzła. Zmiana wersji, która wystąpiła podczas oczekiwania, uruchamia dotychczasową procedurę wycofania nieporównywalnego dowodu.

W obu wersjach zaliczamy pierwszą wysyłkę podczas nauki do rzeczywistych skutków. Końcową odpowiedź klientowi sprawdzamy oddzielnie. Każde użycie sprawdzonej reguły, stan jej wyłączenia i wyniki po ponowieniu są widoczne w zapisach. R016 zawsze odczytuje nieznany wynik, jeżeli dotychczasowa ścieżka sterująca nakazuje takie działanie. Tryb kontroli okresowej nadal może wydać wynik dla nowego zapisu przed jego fizycznym sprawdzeniem.

Zastrzeżenie 7 opisuje sprawdzanie wybranych późniejszych użyć z pamięci oraz lokalne wycofanie klasy po stwierdzeniu sprzeczności. Ponowne wykorzystanie porównywalnego odczytu na drodze fizycznej jest wyborem implementacyjnym. Program zachowuje istniejące kryterium równoważności, rodzinę hipotez, procedurę diagnozy oraz zakres danych dostępnych kontrolerowi.

## Próby

Pięć prób po 24 żądania powtarza te same dane i kolejność co w R015. Obejmują stałe źródło, zmianę po każdej z dwóch stron, pierwsze wystąpienie zmienionej pisowni oraz kontrolę przed wysłaniem. Płacimy za każdą inicjalizację, diagnozę, kontrolę i naprawę. Niezależny od kontrolera program uruchamia parser odniesienia i łączy jego wartości ze śladem fizycznych żądań oraz zapisem odbiorcy. Dla każdej kontroli znanej wartości weryfikujemy też wcześniejszy fizyczny odczyt dokładnego argumentu, zakres, źródło wartości i tożsamość użytego dowodu. W dwóch zmienionych światach test wymaga reakcji na pierwszy odczyt, bez dodatkowego wysłania starej wartości.

Osobny przypadek wyznacza nowe liczby z SHA-256 pliku z iMaca. Wartość opcji długiej to 300 plus pierwszy bajt tego skrótu, a krótkiej jest większa o siedem. Sześć zakończonych żądań tworzy stary kontroler. Nowy kontroler otwiera te same bazy przy tych samych działających procesach usług. Wykonawca zostaje faktycznie zabity w trakcie migracji, po trwałym zapisie odczytu oraz po wyłączeniu reguły. Podczas trzeciego zatrzymania niezależny proces obsługuje drugą klasę. Sprawdzamy zachowanie poprzednich odpowiedzi, brak powtórnej publikacji, rzeczywiste wywołania i odbiór poprawnej wartości przed wznowieniem uszkodzonej strony.

W oddzielnym przebiegu publiczna wersja usługi zmienia się między przygotowaniem kontroli a odczytem. Rejestrujemy wycofanie nieporównywalnego zezwolenia i odczytaną wartość. Dwa testy regresyjne uruchamiają standardowy kontroler z oryginalnym parserem, zarówno dla wartości będącej błędem, jak i dla równoległej pracy dwóch klas.

## Dodatkowa próba następnego klienta

Po pierwszym sprawdzeniu lokalnego wycofania reguły dodaliśmy osobny test konsekwencji dla następnego żądania. W trzech świeżych procesach wykonujemy rzeczywisty R015, rzeczywisty R016 i odczyt bezpośredni. Prywatny konwerter po jednej zmianie rozpoznaje dwa napisy, 412.000 i 412.0000. Pierwszy został wcześniej wykonany fizycznie. Drugi pojawia się dopiero po wykrywalnej sprzeczności w pierwszym. Wszystkie ramiona używają tego samego konwertera, wersji, publicznego opisu i kolejności. Liczymy wszystkie dziewięć żądań, początkowe oraz późniejsze wysyłki, każde wykonanie parsera i wartość zwróconą nowemu klientowi. To skonstruowany test konkretnej konsekwencji błędu.

## Odbiór

Wyniki bieżącego komputera znajdują się w raporcie P1_R016_ODCZYT.md oraz w archiwum wskazanym przez instalator. W pomiarze R016 każdy przypadek wykonujemy po jednym razie na odbiór. Porównujemy głównie liczbę fizycznych wywołań, stan reguł i rzeczywiste wyniki. R015 pozostaje punktem odniesienia do porównań czasowych. Odbiór całości punktów 1–15 na końcowej wersji jest odrębnym etapem.
