# Protokół C6N R001 — bezpieczne wznawianie po utracie epok usług

- Przypięte natywne C6M: `03185e048f190e6d05927648c8ad905458145bd12693d843d99303c3df4fc658`.
- Przypięte źródła: 311 plików, w tym oryginalna transkrypcja AS_FILED. Brak zmian w historycznym R064A OPT i heldout.
- Dwa rzeczywiste, kolejne uruchomienia **GRAPH + SQL + JOIN**, każde z odrębnymi epokami. Utrata starej epoki nie nadaje nowej władzy.
- W obu cyklach po fizycznym sprawdzeniu GRAPH/SQL: rekonstrukcja 2 rodzin z nowych opłaconych E1/E2 i anchorów, cztery certyfikaty i cztery nieidentyczne z nowymi anchorami trwałe wydania (łącznie 8), każde z paid postcheck. P1 w JOIN poprawnie kontynuuje paid origin z pustym H; żadnej fikcyjnej rewalidacji JOIN.
- Stare eventy, ACK i idempotency keys niezmienione. W każdej fazie odrzucić wątpliwe zdalne skutki, active certs i niedokończone naprawy.
- Audyt powtarza każdy nowy origin niezależnymi metodami i wszystkie bounded proof points. 20/20 mutacji odmówionych, w tym cztery z przeliczeniem hashy.
- Uczciwa interpretacja: zaplanowane, czyste restarty źródeł po zakończeniu poprzedniej sesji, nie power-loss failover w półzapisywanej transakcji ani pełny P1.
