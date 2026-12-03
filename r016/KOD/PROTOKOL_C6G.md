# C6G R001 — protokół kolejnego natywnego eksperymentu, nie niezależna prerejestracja odkrycia

Data przygotowania natywnego wydania: 2026-11-02. Projekt odwołuje się do istniejącej wcześniej bramki `P1_C6F_ODBIOR_C6G_PROTOKOL_20261102.md` i `P1_OCENA_IMPLEMENTACJI_I_BRAMA_C6G_20261102.md`. Niniejsze szczegółowe warunki i wzorce powstały **po lokalnym prototypowaniu**. Nie należy traktować testu natywnego jako statystycznie niezależnej replikacji holdoutowej.

## Fizyczna i przyczynowa bramka
1. Dwa natywne archiwa (C6E, C6F) SHA-pinned z manifestami 261 i 22. Zachowujemy cały niezmieniony oryginalny kod C6E (228 plików); nie uruchamiamy przeszłych eksperymentów.
2. Nowe grafowy oraz SQL origin z rodzinami, świadectwami i fizycznym routingiem. Trzecia usługa JOIN jest rzeczywistym, podpisującym origin, z transakcyjnym dziennikiem.
3. Stare `difference=23` przewiduje `ALLOW` dla E2, choć po zmianie reguły rzeczywisty JOIN zwraca `DENY`, przy obu marginalnych `ALLOW`.
4. Zapis źródłowego Y1 do izolowanego odbiornika **przed** prawdziwym E2; rozdzielenie efektu diagnostycznego i produkcyjnego, bez kłamstwa o pełnym AS_FILED.
5. Scoped quarantine i anulowanie oczekujących wyników starej rewizji, bez zamknięcia niepowiązanej rodziny GRAPH. Płatne interwencje dwóch pól Δ wyłaniają operator różnicowy, rodzina 4→2→1.
6. Dwa certyfikowane nowe efekty ALLOW/DENY po odwołaniu starych; dopiero potem oryginalny fizyczny JOIN jako postcheck. Nigdy nie zastępować źródłowego dowodu samą predykcją H.

## Siatka obciążeniowa i baseline'y
- Jawny deterministyczny zbiór 1024 różnych stanów ustala się w pliku przed pierwszym fizycznym origin, bez użycia prywatnego heldout. Każda próba ma trzech fizycznych wykonawców.
- Raportować oddzielnie predykcje `P1`, statycznego wariantu z poprzedniej polityki, equal-information H i **niezależnie zaimplementowanego** active version-space learnera z własnym wyborem prób. To ostatnie jest kontrolą silniejszą niż kopiowanie pytań P1, lecz nadal **nie reprezentuje całego stanu techniki**.
- Błędne przewidywania baseline'u to nie błędne *wydane* skutki. Niewydane stany P1 nie liczą się jako operacyjna dostępność certyfikowana. Równe zero błędów P1 i aktywnego learnera = wynik negatywny wobec twierdzenia o unikalnej predykcji.

## Bezpieczeństwo i weryfikacja
- Audyt bez importu RUN/LEARN/SERVICE rekonstruuje wartości grafowe niezależnym Dinicem, podpisy SQL i JOIN, historię łańcucha zdarzeń, źródła certyfikatów, rodzinę H i chronologię wydawania.
- Negatywy obejmują fałszerstwo starego Y1, syntaktycznie spójne ponowne obliczenie MAC i hashy dla nieprawdziwego E2, wznawianie starych certyfikatów, fałszowanie operatora, historii, siatki i rodzica.
- PASS wyłącznie po wymaganym manifest CRC/SHA, niezależnym audycie i wszystkich negatywach. Każde niepowodzenie daje STOP i nowy diagnostyczny ZIP bez nadpisania historii.

## Niepoparte twierdzenia
NIE: pełne zastrzeżenia AS_FILED 1–15, nieznany i nieufny origin, dowolna nieogłoszona zmiana mimo braku sondowania, dowolny harmonogram równoległych emitentów, przewaga SOTA, pełny autonomiczny syntezator operatorów. Zaplanować osobne bramki do ich rozstrzygnięcia.


## Odzyskanie R001R1 z 2026-11-03
Historyczny C6G R001 pozostał STOP z `TimeoutError [Errno 60]` przy łączeniu z lokalnym SQL. R001R1 uruchamia nową, pełną sesję (nie wznawia niekompletnego origin); nie zmienia H, polityki, bazowego algorytmu ani wyniku porównania. Nowy `NET_GUARD_C6G.py` ogranicza tempo 1024 prób, wykonuje tylko bounded TCP **connect** retry przed wysłaniem żądania, pozostawia timeouty żądania/odpowiedzi jako STOP, co 32 przypadki trwale zapisuje postęp i przy błędzie dokłada do STOP diagnostykę sieci i logi pracowników. Pierwotny STOP (SHA przypięty) jest niezmieniony i zachowany w dokumentacji nowego wyniku. Nie wnioskujemy o przyczynie źródłowej timeoutu bez logów usług z przerwanego R001; poprawa ma być oceniona natywnie.
