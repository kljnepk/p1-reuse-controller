# C6B — protokół prerejestrowany

**Punkt startu**: istniejący C6A R001R1 PASS po naprawie samego testera SQLite; pełny plik rodzicielski przypięty SHA-256 `12b8b0d87b940be02daca2bb3c426587afb63084fafb45022701a5a8555b41b9`. Podstawowe C6A R001 pozostaje historycznym `STOP`.

**Eksperyment**:
1. Kopia 294-elementowego rodzica, 185 niezmienionych plików kodu i 466 zdarzeń historii.
2. Świeże E1 i E2 przez oryginalną czteroetapową usługę, odtworzenie fizycznych CP1 i CP2.
3. Wybór CP3 przez **oryginalny** `FlowAdapter.select/check/probe` na przygotowanym stanie E1. Zmiana tylko `amount` ma uruchomić `opaque_origin` jako jedyną usługę suffixu.
4. Konstrukcja 252 H z obserwacji, siedem adaptacyjnych prób + dwie płatne walidacje → dwie H i rewizja 21.
5. Dzieci ALLOW/DENY, niezależne ograniczone świadectwa grafowe, jedno dostarczenie i jedno oczekujące wydanie.
6. Rzeczywisty CP2 rozstrzyga H. Dwa oddzielne procesy usiłują opublikować rewizję 22 z tego samego rodzica (różne identyfikatory propozycji). **Dokładnie jeden** może wygrać. Niedostarczone wydanie starej rewizji zostaje anulowane.
7. Trzeci proces potwierdza świadectwo starej rewizji przed wyścigiem, lecz próba zatwierdzenia po publikacji nowej rewizji musi zostać odrzucona bez skutku.
8. Dwie nowe certyfikowane odpowiedzi w rev22, trwałe dostarczenie i późniejsza zgodna kontrola origin; na końcu zamknięcie uprawnień.

**Dowody wymagane**: nowa sesja HTTP, 20 fizycznych obliczeń grafowych ponownie przeliczonych Edmondsem–Karpem, zachowany rodowód rodzin, 136 punktów certyfikacji, dokładnie jeden zwycięzca CAS, brak skutków stale, 3 nowe trwałe dostarczenia, wszystkie historyczne bajty i testy negatywne.

**Negatywy**: 26 rzeczywistych manipulacji, z których sześć modyfikuje powiązane hashe/payloady; każda musi zostać odrzucona przez audyt semantyczny.

**Niedowiedzione**: poprawność przy dowolnej liczbie procesów i dowolnych harmonogramach, prawdziwy cluster CAS, odporność na złośliwy system, pełna realizacja zastrzeżeń 1–15, przewaga nad stanem techniki lub dodatnia ekonomika. CP3 rzeczywiście wykonany, lecz nie jest wykazana automatyczna synteza dowolnych kolejnych etapów workflow.
