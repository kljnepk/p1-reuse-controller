# P1 — C6G R001: trzy rzeczywiste origin, strukturalna naprawa JOIN

Identyfikator `P1_R070C6H_C6G_THREE_ORIGIN_STRUCTURAL_BIND_R001_20261102`.

## Co jest wykonywane

- Z archiwów natywnych C6E i C6F walidujemy **wszystkie** SHA/CRC/manifesty. Oryginalny kod C6E jest kopiowany bajtowo, bez łatania R064A OPT, bez odczytu prywatnego heldout.
- Świeży grafowy origin z oryginalnego kodu oraz świeży transakcyjny SQL, w obu przypadkach z certyfikacją i rodzinami H, uruchamiane przez istniejące `RUN_C6D.exercise`.
- Trzeci origin JOIN zmienia **strukturę** z samego `difference==23` na `difference==23 AND graph.credit-sql.locked>=28`. Zmiana jest kontrolowana z osobnego endpointu administracyjnego, ale **nie jest przekazana jako rozwiązanie do GRAMMAR_C6G**. Test nie dowodzi w pełni autonomicznego wykrycia nieoznajmionej zmiany na nieufnym hoście.
- Stare `Y1` dla klasy `K1` jest *rzeczywiście zapisane jako skonsumowany skutek w izolowanym odbiorniku diagnostycznym* przed fizycznym E2. Nie twierdzimy, że błędne Y1 trafiło na produkcyjny receiver; to świadoma granica bezpieczeństwa i odrębna bramka wierności AS_FILED.
- Płatne interwencje `graph.credit` i `sql.locked`, generowanie czterech kandydatów H z pary obserwacji, rodzina **4→2→1**, kwarantanna starego certyfikatu, nowa poprawna rodzina i dwa certyfikowane wyniki ALLOW/DENY z późniejszym prawdziwym postcheckiem.
- 1024 różne fizycznie wykonane potrójne żądania graf–SQL–JOIN na *publicznej siatce ustalonej przed treningiem*; to NIE jest prywatny heldout ani 1024 wydane efekty P1.
- Porównania: statyczna reguła sprzed zmiany, kontrola equal-information, niezależny aktywny learner (ten sam jawny słownik operatorów i własne fizyczne próby). Rzeczywiste błędy tylko dla wydanych skutków P1; błędy statycznego predyktora na siatce są **kontrfaktycznymi błędami predykcji**, nie błędnie dostarczonymi operacjami produkcyjnymi.

## Ograniczenia

- Słownik operatorów z góry obejmuje projekcje i odejmowanie między dwoma jawnie zmienionymi polami. Nie jest to nieograniczona synteza.
- Certyfikator kontrolowany zna obie wersje kontraktu usługi JOIN. To nie jest formalna gwarancja dla dowolnego obcego origin.
- Zmiana polityki jest zarządzana przez administracyjny test harness; monitor musi zapytać origin zanim wznowi wydawanie. Nie dowiedziono wydawania bezpiecznego przy całkowicie niewidzialnym drift i dowolnym harmonogramie.
- Zastrzeżenia AS_FILED 1(a–i) oraz 2–12 mają w tej edycji bramki **PARTIAL** (w szczególności rzeczywiste pełne ponowne użycie Y1 w produkcyjnym przepływie, replay wszystkich kombinacji podzbiorów Δ ze źródłowych CP E1 i routing Ychild). Nie deklarujemy pełnej implementacji.
- Niezależny active baseline na tym zadaniu **może osiągnąć taki sam wynik**. Nie ma dowodu unikalnej przewagi SOTA. Warianty produkcyjnych efektów, wersji kontekstu, odporności wielohostowej oraz opóźnionej niesygnalizowanej zmiany są nadal otwarte.

Nie powtarzać uruchomienia po STOP; zachować historyczne wyniki i pełną diagnostykę.


## Odzyskanie R001R1 z 2026-11-03
Historyczny C6G R001 pozostał STOP z `TimeoutError [Errno 60]` przy łączeniu z lokalnym SQL. R001R1 uruchamia nową, pełną sesję (nie wznawia niekompletnego origin); nie zmienia H, polityki, bazowego algorytmu ani wyniku porównania. Nowy `NET_GUARD_C6G.py` ogranicza tempo 1024 prób, wykonuje tylko bounded TCP **connect** retry przed wysłaniem żądania, pozostawia timeouty żądania/odpowiedzi jako STOP, co 32 przypadki trwale zapisuje postęp i przy błędzie dokłada do STOP diagnostykę sieci i logi pracowników. Pierwotny STOP (SHA przypięty) jest niezmieniony i zachowany w dokumentacji nowego wyniku. Nie wnioskujemy o przyczynie źródłowej timeoutu bez logów usług z przerwanego R001; poprawa ma być oceniona natywnie.
