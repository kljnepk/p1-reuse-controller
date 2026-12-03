# P1 C6Z — korekta zależności od przykładu

C6Z jest osobną gałęzią wykonawczą opartą na odebranym C6Y. Oryginalny ZIP C6Y i odbiór profilu referencyjnego pozostają bez zmian. W nowym katalogu świadomie zmieniamy trzy odziedziczone pliki: LANGUAGE_C6M.py, LANGUAGE_C6T.py i CONTROLLER_C6T.py. DEPENDENCIES_C6Z.json podaje stare i nowe SHA. Pozostałe 455 źródeł rodzica są zachowane bajtowo.

## Co ustalono

Mechanizm opisany w P1 pozostaje rozpoznawalny w wykonywanym kodzie: zachowane E1 i Y1; wykryta nierównoważność; różnice Δ; podstawienia podzbiorów Δ do oryginalnych checkpointów; rzeczywiste wywołania; eliminacja hipotez; lokalna naprawa klas; późniejsze ponowne użycie i wyłączanie błędnych klas. Nie znaleziono w badanej ścieżce zastąpienia tej sekwencji zwykłym dopasowaniem gotowej etykiety.

Nie jest to dowód nowości względem literatury ani przewagi. Nie wykonano przeglądu stanu techniki. Zgodność z 24 pozycjami profilu referencyjnego oraz wykorzystanie całego potencjału koncepcji to różne pytania.

W samym dostarczonym opisie P1 punkt 1(g) wymaga zadanej skończonej rodziny hipotez. Skończoność nie jest odstępstwem. Ograniczeniem były m.in. stały parametr 23, ignorowany zapisany bridge_offset, limit trzech składników oraz granice zakresu wpisane pod konkretny przykład. Profil referencyjny tych granic nie przekraczał, dlatego jego wcześniejsze PASS nie zostają unieważnione.

## Co poprawiono

1. W wykonywanym języku liniowym predykcja używa zapisanego bridge_offset. Brak parametru zatrzymuje tę ścieżkę. Nie ma cichego podstawienia 23.
2. Rozszerzanie rodziny korzysta z generycznego rdzenia RELATIONS_C6Z. Pola pochodzą z obserwowanych współrzędnych i zależności dotychczasowych hipotez. Progi wynikają z kontrastów. Dopuszczalne współczynniki, liczba składników i budżet pracy są jawne; kontroler odczytuje je z PUBLIC_CONTRACT.json.
3. Wyczerpanie budżetu jest odrębnym błędem. Nie udaje dowodu, że H jest puste. Nie publikuje częściowo przeszukanej rodziny jako kompletnej. Ten etap zatrzymuje wykonanie; automatyczne zarządzanie budżetem i przejście do pracy usługowej pozostają osobnym rozszerzeniem.
4. Opcjonalny tryb DECLARED_DOMAIN buduje zakresy po rozszerzonej naprawie z zadeklarowanych zakresów usług, kotwicy E1/G1 i zgodności wszystkich pozostałych H. Używa go dodatkowy pełny scenariusz. Domyślny profil REFERENCE_COMPATIBILITY zachowuje poprzednią politykę zakresów dla porównywalnej regresji.
5. Parametry i źródła tych reguł są trwale zapisane w z_semantics wraz ze zdarzeniem w jednej transakcji. Restart z inną semantyką zostaje odrzucony.

## Co jest testowane

- 11 wcześniejszych scenariuszy przez CONTROLLER_C6Z: 18 SIGKILL, 22 efekty potomne, 7 faktycznych anulowań, 24 uprawnienia obserwacyjne.
- Dodatkowy scenariusz bieżącej maszyny z DECLARED_DOMAIN: 1 SIGKILL, 2 efekty, 2 uprawnienia; niezależne odtworzenie dwóch zakresów z zapisanych danych.
- 136 odziedziczonych bramek, 42 nowe sprawdzenia rdzenia, adaptera i trwałego związania parametrów.
- 9 wygenerowanych światów: zmienione nazwy, przesunięcia i skale całkowitoliczbowe, G1, cztery konieczne składniki oraz współczynnik 3. 1620 punktów oceny nie jest przekazywanych do uczenia.
- Ablacje: ponowne ograniczenie do trzech składników albo współczynników o module do 2 daje puste H w odpowiednich zadaniach. Pokazuje to użycie rozszerzenia, a nie tylko zmianę nazwy modułu.
- 342 wcześniejsze falsyfikacje oraz 8 nowych, w tym 2 z ponownie przeliczonymi sumami kontrolnymi. Razem 350; 83 z ponownym zapieczętowaniem.

Przypadki generowane są deterministycznie po utrwaleniu skrótów kodu. To testy metamorfizmu i odłożonych punktów, nie zewnętrzny tajny benchmark. Test czterech pól i współczynnika 3 dotyczy rdzenia oraz języka używanego przez kontroler; nie jest przedstawiany jako pełny przebieg usługowy z przemianowanym schematem.

## Co pozostało

1. Pełny transport i początkowy język G1 nadal używają schematu GRAPH/SQL oraz historycznych cech. C6Z usuwa ograniczenia z rozszerzonej ścieżki liniowej, nie ze wszystkich dawnych etapów.
2. Kolejny wartościowy krok: jeden nowy scenariusz całej maszyny ze zmienionym schematem i regułą spoza starego profilu, wyprowadzonymi z jawnego opisu pól. Zachować E1, checkpointy, prawdziwe interwencje i efekty; porównać z ograniczoną gałęzią.
3. Reprezentatywna walidacja pozostaje kryterium empirycznym. Zgodność H nie dowodzi prawdziwości poza zbadanym zakresem. Autorytety GRAPH/SQL pozostają zaufane.
4. Język jest skończony, liniowy, całkowitoliczbowy. Nowe operatory i reprezentacje trzeba motywować konkretnym kontrprzykładem. Nie rozszerzamy ich dla samego zwiększania liczby testów.
5. Usługi działają na jednym hoście. Migracja usług między hostami i przewaga kosztowa nie zostały tu wykazane.

## Uruchomienie i pliki

Pobierz P1_C6Z_JEDEN_PLIK_R001_20261114.sh. Polecenie z wiadomości sprawdza SHA przed uruchomieniem. Wymagany jest oryginalny ZIP C6Y (SHA 33fe1d5b41809c7ca8dd40c8def853f79fc52bad14ce14eb82ec90a80de154b6) w ~/implementacja_p1/do_odeslania oraz istniejący Python 3.10 lub nowszy. Skrypt nie pobiera zależności.

Nowy etap: ~/implementacja_p1/narzedzia/P1_R070C71_C6Z_RELATIONAL_FIDELITY_R001_20261114. Zapisuje źródła, jawne różnice, kontrakty, bazy, ślady, testy i dokumentację. Wynik: ~/implementacja_p1/do_odeslania/P1_R070C71_C6Z_RELATIONAL_FIDELITY_R001_20261114_WYNIKI.zip. Skrypt wywołuje pokazanie wyniku w Finderze. Powtórny start nie nadpisuje zakończonego etapu. Przy STOP zachowuje diagnostykę.

Wynik kwalifikacji Linux dostarczony z paczką należy odróżnić od późniejszego wyniku Darwin na iMacu. Nie wyznaczamy procentu ukończenia z liczby plików lub testów.
