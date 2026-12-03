# P1 — C6E R001: cross-domain causal bind

**Status wydania:** kandydat do wykonania natywnego; lokalny PASS nie oznacza wykonania na iMacu.

Nowa, autonomiczna gałąź `~/implementacja_p1/narzedzia/P1_R070C6F_C6E_CROSS_DOMAIN_CAUSAL_BIND_R001_20261101/`; wynik wyłącznie jako nowy ZIP w `do_odeslania/`. Instalator kontroluje SHA-256 natywnego C6D oraz wszystkie 241 plików jego manifestu przed utworzeniem nowego eksperymentu. Kopiuje 217 oryginalnych plików `KOD`, bez ich modyfikowania. Nie dotyka R064A OPT ani prywatnego heldout.

## Badany problem

Dwa rzeczywiste origin (grafowy solver przepływu i transakcyjny SQL) niezależnie zwracają `ALLOW`. Wspólny proces nadal może być błędny, jeżeli pominięto relację ilościową pomiędzy domenami. Lokalny join worker zwraca `ALLOW` wtedy i tylko wtedy, gdy oba wyniki składowe są `ALLOW` i `graph.amount - sql.requested == 23`.

Generator H nie importuje kodu join workera. Stosuje zadaną, skończoną rodzinę 16 kandydatów opisujących różnicę między polami z obu domen (offsety 20–27; szerokości 0/1). Dwa rzeczywiste świadectwa redukują rodzinę do dwóch modeli, a kolejny płatny przypadek do jednej relacji.

## Dlaczego to nie tylko przepięcie dwóch niezależnych usług?

- Potwierdzony przypadek, w którym *oba* źródła zwracają `ALLOW`, a łączna operacja ma wynik `DENY`.
- Błędne łączne Y1 jest skonsumowane w osobnym trwałym odbiorniku diagnostycznym, przed fizycznym E2.
- Jeden ledger i prawdziwe transakcje `BEGIN IMMEDIATE` dla rodzin, rewizji, pozwoleń i odbiorcy.
- Świadectwo JOINT musi dziedziczyć dwie aktywne, zakresowe certyfikacje rodzicielskie. Sama jednomyślność H nie uprawnia do wydania.
- Po lokalnym odebraniu uprawnień SQL następuje wyłączenie potomnego certyfikatu JOINT i anulowanie oczekującego wydania. W chwili kaskady GRAPH pozostaje nienaruszony.
- Dwa wyniki JOINT są wydawane przed kontrolnymi, fizycznymi wywołaniami origin dla ich par wejść.

## Konkurencyjne punkty odniesienia

Na ograniczonym, 64-elementowym obszarze łączenie samych wyników składowych daje 32 błędy, naprawiony P1 daje 0. **Punkt odniesienia z ręcznie zakodowanym poprawnym warunkiem również daje 0 błędów.** Nie wyprowadzamy stąd twierdzenia o unikalnej zdolności ani przewadze nad współczesnym stanem techniki. Badamy autonomiczne rozpoznanie brakującej relacji.

## Granice badania

Zaufany lokalny host, trzy przypięte lokalne procesy HTTP, znany kontrakt join dostępny certyfikatorowi, skończony język H, zakresowe dowody na 32+32 parach, brak niezależnej zdalnej atestacji, brak rozproszonej transakcji biznesowej, brak rzeczywistego wyścigu wielu hostów. Join worker ufa etykietom przesłanym przez zaufany adapter; niezależny audyt wiąże je z oryginalnymi świadectwami obydwu origin. Złośliwy klient lub OS pozostaje poza modelem zaufania.

**Nie wykazano przewagi kosztowej, szybkościowej ani unikalności wobec najlepszych metod. Nie jest to pełna realizacja P1.**

Zapisujemy wszelkie STOP, negatywy i wszystkie poprzednie archiwa. Nie maskujemy błędów przez ponowne nadpisanie.
