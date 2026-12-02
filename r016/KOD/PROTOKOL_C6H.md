# C6H R001 — prerejestrowana bramka AS_FILED 1(a–i)

1. **E1:** fizyczny origin grafowy i SQL, JOIN Y1 `ALLOW`; zachowane oryginalne stany normalizacji, kontekstu i prepared, epoki, SHA źródeł oraz pełne fizyczne świadectwa.
2. **Historyczna klasa:** stara rodzina H z E1 i obserwacji negatywnej, historyczne dostarczenie oraz osobne oczekujące wydanie, którego nie wolno dostarczyć po zmianie.
3. **Δ:** zmiany `graph.credit:28→27`, `graph.amount:28→29`, `sql.locked:0→1`, `sql.requested:5→6`. Sprawdzić fizycznie wszystkie **15** niepustych podzbiorów, zachowując inne pola E1 i wiążąc id/skróty źródła E1 z wynikami próby.
4. **Źródłowy FlowAdapter:** graf tylko `amount` wybiera CP3 (suffix `opaque_origin`), `credit`/`credit+amount` wybiera CP2 (`prepare→origin`), za stary CP2 wymusza CP1 (`context→prepare→origin`), wszystkie złe konteksty powodują odmowę bez origin. SQL analogicznie CP3 dla `requested`, CP2 dla `locked`, obydwa z rzeczywistym source prepared-state.
5. **Nieidentyfikowalność jednostkowych interwencji:** `amount`=DENY, `requested`=DENY, oba razem=ALLOW. Zabraknięcie którejkolwiek interwencji lub podmiana źródła → STOP.
6. **Naprawa:** po administracyjnym flipie realny E2=DENY, dawne Y1 uprzednio skonsumowane wyłącznie diagnostycznie; scoped quarantine JOIN i niezmienność aktywnego GRAPH/SQL; źródłowa gramatyka operatorów 16→4→2→1, dodatkowy płatny anchor ALLOW.
7. **Ychild:** dwie pochodne klasy o zweryfikowanym zakresie, ALLOW i DENY, wydają *fizycznie pozyskane Ychild* dla dwóch nowych semantycznie punktów bez nowego origin w czasie issue/ACK. Późniejsze origin 2/2 zgodne. Trzeci punkt poza klasą wymaga nowego płatnego origin.
8. **Testy negatywne:** 28 niezależnych mutacji środowiska dowodowego, pięć z przeliczonymi danymi lub podpisami. Każda musi zostać odrzucona semantycznie przez audyt bez importów RUN, Bridge, kernel ani service.
9. **Kwalifikacja:** pełny START z natywnym C6G R001R1 (SHA `a98fea1069fa8867ff324cd8f04211f13448a0a75c273c87ba793a38cd36045e`), CRC+manifest+244 źródła identyczne, selftest, run, audyt, negatywy, manifest wynikowy, Finder.

**Założenia ograniczające:** policy-aware certifier jest świadomie zaufany; nie ma dowodu uniwersalności ani przewagi SOTA. To źródłowo wierniejszy etap laboratoryjny, nie formalne domknięcie AS_FILED 1–15.
