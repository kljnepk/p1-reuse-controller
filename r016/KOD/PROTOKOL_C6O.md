# C6O R001 — prerejestrowany kontrakt

**Rodzic:** natywny C6N (368 plików, 320 plików kodu), SHA `a93444b4d12926aa8f8dfe9edf5a716affef92f25ad4b0c3fa127de871c15f9c`.

**Warunek początkowy:** wszystkie historyczne epoki OFF, brak niewiadomych outbox, żadnych oczekujących wydań; rodzic bajtowo nienaruszony. P1 nie wznawia JOIN po wyczerpaniu języka H.

**Kwalifikacja:** 3 świeże fizyczne epoki, rzeczywiste E1/E2, 4 nowe certyfikaty GRAPH/SQL i 4 nowe lokalne skutki z kwalifikacji. JOIN nie otrzymuje nowego certyfikatu reuse.

**Niepewne operacje zdalne:** 5 prób przez istniejącą bazę outbox i automatyczne skanowanie nierozliczonych identyfikatorów: AFTER_COMMIT, CLIENT_SIGKILL, BEFORE_COMMIT, STATUS_UNAVAILABLE, STALE_GENERATION. Prawidłowy wynik: dokładnie 4 fizyczne zapisy odbiorcy, 4 ACK, 4 post-issue paid origin i 1 odmowa generacyjna; dwa `ABSENT` muszą mieć podpisy i poprzedzać ponowne użycie tego samego op_id. W scenariuszach bez statusu nie wolno automatycznie ponawiać.

**Dowody:** trzy realne kody wyjścia `-9`; zewnętrzny `effects` i `physical_log` w osobnej SQLite; historia `l_outbox`, `o_recovery`, certyfikaty, fizyczne GRAPH/SQL/JOIN, podpisane statusy HMAC, jednoznaczne powiązanie z lokalnym odbiorcą i postpaid. Niezależny audyt rekonstruuje wynik origin grafowy Dinicem i wynik SQL, porównuje rodzica i wszystkie źródła. Manipulacje fałszują także HMAC i recompute łańcucha dowodów.

**Niedowiedzione:** gwarancja dla niekontrolowanego zewnętrznego API, system rozproszony bez wspólnego autorytatywnego rejestru, hardware crash/power loss, atomowa transakcja przez wiele obcych źródeł, pełne zastrzeżenia AS_FILED 1–15 i przewaga nad niezależnym poprawnym implementacyjnie baseline idempotentnym.
