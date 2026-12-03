# P1 C6K R001 — atomowe zatwierdzanie Ychild w oknie monitor–skutek

Natywny C6J udokumentował lukę: poprawny canary JOIN może zostać uzyskany przed zmianą polityki, a dawne uprawnienie — nieważne w momencie wykonania. C6K testuje **dwa kontrolowane przejścia** w osobnym procesie administratora, oba celowo pomiędzy poprawnym canary a fizycznym zatwierdzeniem Ychild. Kontroler P1 nie otrzymuje uprzedniego komunikatu o zmianie.

Nowa usługa `JOIN_SERVICE_C6K.py` łączy w **jednej transakcji SQLite**: sprawdzenie generacji, zapis skutku i jednoznaczny identyfikator odbiorcy. Podpisana dzierżawa („lease”) pochodzi z realnego fizycznego canary JOIN. Po zmianie generacji dawna dzierżawa jest odrzucana (`DENIED_STALE_GENERATION`) i **nie tworzy efektu**. Cztery poprawne, nieidentyczne Ychild są zatwierdzone z bieżącymi dzierżawami; utracony lokalny ACK po zdalnym zapisie jest odtwarzany idempotentnie bez powtórnego skutku.

W P1 zachowane są: źródłowy graf R062A, SQL, JOIN, fizyczne kontrprzykłady E1/E2/Δ, rodziny hipotez 2→(2→1)→(2→1), lokalna kwarantanna JOIN, odwołanie oczekujących wydań, dowody zakresowe z osobnym zaufanym certyfikatorem, fizyczne kontrole po wydaniu i niezmieniony rodzic C6J.

**Granice bezpieczeństwa:** receiver weryfikuje podpis monitora i generację, lecz nie waliduje samodzielnie matematycznej poprawności certyfikatu P1; tę sprawdza zaufany lokalny kernel/certyfikator. To nie jest niezależny, wrogi origin, system rozproszony ani formalny dowód bezpieczeństwa przy dowolnym harmonogramie procesów. Dokładne wyniki podano dla dwóch przejść 0→1→2 i skończonych modeli. Standardowe CAS/fencing również może usuwać taką lukę TOCTOU. **Nie deklarujemy wyłącznej przewagi P1 ani kompletnej realizacji AS_FILED 1–15.**

Wyniki porównawcze służą do testowania klas ochrony: poprzednia reguła `>=28` myli się na 8 z 16 fizycznych punktów fazy 2; P1 po naprawie i oracle weryfikujący każdy punkt mają 0 błędów. Ten sam informacyjnie learner dopasowujący `>=29` również uzyska 0 błędów; pełny oracle wykonuje dodatkowe 16 wywołań origin na siatce, których nie utożsamiamy z kosztami certyfikatów P1.
