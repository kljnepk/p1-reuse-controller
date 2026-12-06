# SECURITY-R2-002 — wyniki uzupełniające

Stan na 2026-12-06. Ten aneks uzupełnia, ale nie zastępuje `VERIFICATION.md` ani pierwotnego testu Daybreak.

## Tożsamość i wynik

- Repozytorium bazowe: `kljnepk/p1-reuse-controller`, `main` `b7dd77c9745a71ca352d3a3511e1a030937a8c18`.
- Zamrożona baza R016: `dc725eb24d165bb1ea75cc3fd500a24cacd5f93a`.
- Finding Daybreak: `acf_4729e592ea8815c679a9fb7627413ed5`; rewizja R2: `arp_41744714a142186712c6bbd1907677c9`.
- Oryginalny 8-plikowy diff ma SHA-256 `91c88952ac525594f12835001117fc33e8dca69ccbf99a067687f22424e94e53`; wewnętrzny `source.patch` ma SHA-256 `17c36078bc252c599b4613c36b6124b478724572c9154218e6d630a1f1dc901c`.
- Oryginalny suplement Linux: 26/26 asercji i 3 rzeczywiste SIGKILL-e w każdym wariancie. Na iMacu oryginalny `probe.py` również dał 26/26 i 3/3 w obu wariantach.
- Osobny, instrumentowany harness zapisał przed SIGKILL-em, po SIGKILL-u/przed wznowieniem i po wznowieniu migawki czterech baz SQLite dla każdego przerwania: 36 obrazów na wariant, 72 łącznie. Wszystkie miały `PRAGMA integrity_check = ok`, a zapisane SHA-256 zgadzały się z plikami.
- Stany obu wariantów zgadzały się: publikacja po przerwaniu nie zwiększyła liczby efektów; wznowiony autoryzowany dispatch dopisał jeden efekt i zakończył inbox `DONE` oraz outbox/issue `ACKED`; nieaktualna generacja zakończyła się `DENIED`, bez dodatkowego efektu.

## Granice wyniku

Są to testy lokalne na rzeczywistych procesach i TCP loopback, w wyprowadzonym fixture z rozszerzonym zakresem. Potwierdzają zachowanie badanych przejść, nie pełną odporność ani przewagę algorytmiczną.

Oryginalny `tests/test_runtime.py` rewizji R2 nadal nie przeszedł: setup zatrzymał się na `PHYSICAL_FALLBACK` przed osiągnięciem `SEND_STARTED_DURABLE`, więc `unittest` zgłosił `testsRun=0`. Suplement `probe_supplement.py` nie jest zamiennikiem tego testu i nie usuwa tej blokady.

Pierwsza próba dodatkowego harnessu bez uprawnień do lokalnego bindu zakończyła się `PermissionError: [Errno 1] Operation not permitted` przy `127.0.0.1`. Po jawnie ograniczonym uruchomieniu lokalnych usług loopback przebiegi obu wariantów przeszły. Błąd startowy środowiska zachowano w pakiecie dowodowym.

Nie oznaczono findingu jako naprawionego. PR #4 pozostaje otwarty i niescalony.
