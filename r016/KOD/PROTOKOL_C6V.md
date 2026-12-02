# C6V — protokół i zakres

Przy pierwszym starcie publiczna konfiguracja hypothesis_mode jest zapisywana do v_policy. ACTIVE jest domyślne dla zgodności z C6U; CONSENSUS musi być jawne. Restart nie może zmienić trybu. Nie jest to przełącznik kontraktu ani podanie uczącemu funkcji prawdy.

CONSENSUS po wyczerpaniu podzbiorów Delta zachowuje zgodne z dowodami H. Dodatkowa walidacja obejmuje jednomyślne punkty publicznej siatki reprezentatywnej. Certyfikat jest związany z G1, wszystkimi H, konkretnym fizycznie zapisanym wynikiem i ograniczonym zakresem. Rozbieżne żądanie przechodzi przez fizyczny fallback.

Przed I/O powstaje v_disputes: identyfikator żądania, identyfikator przyszłego wyniku, rewizja, skrót H, PLANNED. Po utrwaleniu odpowiedzi clarify wymaga zgodności planu, wyniku, żądania, kontekstu i ściśle mniejszej niepustej rodziny. Odwołanie, anulowanie nigdy niewysłanych INTENT, zapis zadania walidacji, historia zmiany H i stan APPLIED są jedną transakcją. Brak źródła lub niespójność powoduje rollback. Oryginalne źródło poprzedniej naprawy jest zachowane. Wyjście procesu po trwałym wyniku, ale przed clarify, kończy się po restarcie zastosowaniem tego samego wyniku.

Pierwszeństwo ma uzgodnienie SENDING. Nie wolno anulować niepewnego wysłania. Następnie odzyskiwane są trwałe odpowiedzi, trwa naprawa, kontrola po ACK, przyjęcie żądań i fallback, na końcu wysyłka INTENT. Te priorytety nie są gwarancją sprawiedliwości przy nieograniczonym strumieniu nowych żądań. W przebiegach skończonych kolejka opróżnia się. Każda wysyłka ponownie sprawdza aktualną władzę certyfikatu; odbiorca używa idempotentnego klucza i wiąże payload.

Nadzorca dostarcza tylko żądania, kontrolowane zmiany kontraktu w ACTIVE i SIGKILL. Nie wybiera modelu za kontroler, nie uruchamia fit/publish/repair i nie naprawia jego baz. W CONSENSUS kontrakt jest stały od E1 do końca. Usługi pozostają żywe podczas restartów kontrolera. Stanowe źródła są odpytywane przez rzeczywisty HTTP; fizyczne ślady, SQLite i HMAC audytowane po zatrzymaniu usług. Brak zewnętrznego ruchu sieciowego.

Audyt konsensusu nie importuje kontrolera ani generatora. Niezależnie odtwarza GRAPH algorytmem Dinica, fizyczne SQL/JOIN, podpisy, kolejność, oryginalne E1, legalność checkpointów, siedem podzbiorów i zachowanie reszty pól, pozostałe modele, certyfikowane zakresy, faktyczne anulowania i skutki. Gałąź ACTIVE audytuje przypięty AUDIT_C6U.py. Falsyfikacje liczą się tylko przy oczekiwanej asercji audytora; wyjątek wykonania lub mutacja bez zmiany danych oznaczają błąd testu.

Granice: skończony język, znany prywatny kontrakt u certyfikatora, jeden host. Nie wykazano dowolnego restartu usług, utraty sieci ani odzyskiwania niepewnego origin I/O; odziedziczona odmowa takiego I/O pozostaje. Pełna macierz bieżącego P1 pozostaje otwarta w jawnie wskazanych wariantach. Sama liczba testów, plików czy kontrolowanych zabójstw procesu nie jest miarą kompletności P1.
