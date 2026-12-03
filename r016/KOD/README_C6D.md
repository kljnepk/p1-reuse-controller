# P1 C6D R001 — wspólne wykonywalne jądro przyczynowe dla grafu i SQL

**Zakres:** dwa świeżo uruchomione fizyczne origin (zachowany graf R062A i transakcyjny SQL), jeden moduł `KERNEL_C6D.py` i jedna baza sterująca `UNIFIED_P1.sqlite`.

Kernel nie importuje domenowych modułów grafowych ani SQL. Oba adaptery dostarczają fizyczne odpowiedzi i oddzielne świadectwa zakresowe. Wspólny kernel egzekwuje: wiązanie epoki i źródła, E1/E2/Δ, rejestr checkpointów, walidację H względem płatnych obserwacji, rewizje rodziny, revocation, certyfikację, bramkę, trwałe ACK, późniejszą kontrolę origin i zamknięcie sesji.

Eksperyment ma po jednej rodzinie 2→1 na domenę, dwa wydania certyfikowane i dwa późniejsze paid checks w każdej. Oba połączenia pochodzą z nowych, realnych procesów HTTP; grafowy solver i SQL nie są zastępowane emulatorem do wydania odpowiedzi. Niezależny audyt **ponownie oblicza** wynik grafowy Dinicem oraz SQL według semantyki kontraktu. Testy negatywne sprawdzają także fałszerstwa z przeliczeniem hashy.

**Granice:** polityki i znane kod źródłowy oba dostępne zaufanym lokalnym certyfikatorom. Uczący H pozostaje ograniczony dwoma domenowymi językami hipotez. Dwa workflow współpracują przez wspólną władzę decyzji, lecz nie są jednym złożonym transakcyjnym procesem biznesowym ani ogólnym pluginem dla dowolnych węzłów. Nie przeprowadzamy wielohostowego CAS, hardware attestation, niestandardowego rozszerzenia gramatyki ani dowodu przewagi ekonomicznej/funkcjonalnej nad całym stanem techniki. To **nie jest pełny P1** ani opinia prawna.

**Nienaruszalność:** natywny rodzic C6C jest czytany, weryfikowany SHA-256 / manifestem 347 plików i używany wyłącznie jako źródło bajtowo przypiętych plików kodu. Zawartość oryginalnego ZIP nie jest zmieniana. R064A OPT i prywatny heldout nie są otwierane.
