# P1 C6Y — uprawnienie na podstawie obserwacji

C6X przyjęty: natywny Darwin, 932 wpisy manifestu, 445 źródeł, 11 scenariuszy, 18 SIGKILL, 114 bramek, 330 mutacji. Ponowne audyt, selftest i negatives dały raporty identyczne bajtowo. C6Y zachowuje wszystkie 445 plików i dodaje nową warstwę.

## Co znaleziono przy końcowym odbiorze

Macierz 1(a–i), 2–15 pomijała osobne sprawdzenie wstępnej granicy wiedzy w punkcie 1. Uczący budował H z prób, lecz funkcja RUNTIME_C6T.ProofJoin.make_proof znała dokładną prywatną regułę JOIN. Kontroler wywoływał ją przy dopuszczaniu cache. Dotychczasowe PASS pozostają prawdziwe w swoim opisanym profilu; nie stanowią pełnego odbioru P1.

C6Y zastępuje tę funkcję uprawnieniem obserwacyjnym: niepuste H zgodne z opłaconymi fizycznymi próbami, kompletna zadeklarowana walidacja reprezentatywna, świeże kotwice ALLOW/DENY, niezmienione zakresy rodziców, kontekst oraz jednomyślność w zakresie. Wywołanie znanych historycznych funkcji prywatnego certyfikatora przerywa proces przed ich wykonaniem. Prawdziwa reguła pozostaje w usłudze i audycie offline.

To jawna zmiana siły gwarancji. Uprawnienie potwierdza spełnienie kryterium empirycznego, a nie matematyczną równoważność dowolnego nieznanego węzła. Rodzice GRAPH/SQL nadal mają zaufane zakresy. Historyczny kod jest zachowany na dysku; nie deklarujemy izolacji przed złośliwym odczytem źródeł.

## Uruchomienie

Pobierz P1_C6Y_JEDEN_PLIK_R001_20261113.sh do Downloads. Użyj polecenia SHA z wiadomości. Skrypt zawiera nową paczkę; wymaga przypiętego natywnego wyniku C6X w ~/implementacja_p1/do_odeslania oraz istniejącego Pythona P1. Nie pobiera zależności i nie nadpisuje wcześniejszych etapów.

Wynik: ~/implementacja_p1/do_odeslania/P1_R070C70_C6Y_OBSERVATION_AUTHORITY_R001_20261113_WYNIKI.zip. Finder otrzymuje polecenie pokazania pliku. Odeślij ZIP i końcówkę logu. Przy STOP zachowaj log i ZIP STOP.

Całe 11 scenariuszy wykonuje CONTROLLER_C6Y.py. Oczekiwane: 18 SIGKILL, 22 efekty potomne, 7 rzeczywistych anulowań, 24 uprawnienia obserwacyjne; 136 bramek i 342 mutacje. Bieżący wynik kwalifikacji Linux oraz natywny odbiór są oddzielne. Status pozostaje NOT_FULL_P1 do odbioru C6Y i zamknięcia macierzy 24 pozycji. Nie wyznaczamy procentu ukończenia z liczby testów.
