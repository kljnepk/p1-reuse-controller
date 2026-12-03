# C6J R001 — kontrakt badawczy

**Cel:** sprawdzić, czy P1 może wykryć zmianę JOIN **na podstawie własnego, rzeczywistego kontrprzykładu**, bez przekazania monitorowi administracyjnego sygnału wersji, po czym odwołać tylko dotknięty zakres, naprawić H i bezpiecznie uruchomić reuse Ychild.

## Kryteria przed pomiarami

1. Natywny C6I o SHA-256 `e14c0d0387c806c3c946ab3ebfccb322557db2d872ea44c62fc05cc2dd02ca01`, dokładny manifest 296 plików i 263 pliki kodu niezmienione, status PASS w ograniczonym zakresie. Bez uruchamiania historycznego C6I.
2. Trzy nowe procesy fizyczne. Źródłowy JOIN E1 `ALLOW`, punkt kontrolny `ALLOW`, historyczny Ychild ACK, późniejsza fizyczna kontrola `ALLOW` przed zmianą.
3. Nowa partia nie może wydać starego PENDING bez świeżego monitoringu. Osobny wykonawca testowy dokonuje jednego flipu JOIN i nie przekazuje administratorowej odpowiedzi learnerowi / Guard. Ślady raw JOIN zapisują podpis fizyczny do audytu.
4. Monitor na **tym samym punkcie** otrzymuje fizyczny `DENY`, bez używania pola `phase` w predykacie wykrycia. Dopiero wtedy może nastąpić lokalna kwarantanna JOIN i udostępnienie dowodu zmiany zaufanemu certyfikatorowi.
5. Rodzina H jest fizycznie diagnozowana, `4→2→1`; pomiar monitorujący uczestniczy w eliminacji, zamiast być powtarzany. GRAPH/SQL pozostają aktywne podczas kwarantanny JOIN. Stare `ACK` nie zostaje wymazane.
6. Nowa rodzina rev3 + certyfikaty + świeże świadectwo monitora, dwa nieidentyczne Ychild rzeczywiście dostarczone bez paid origin w chwili wydania, dwa fizyczne postchecki.
7. Ustalony przed zmianą grid 32 punktów; 32 faktyczne origin porównujące dawną statyczną politykę z naprawioną H. Nie utożsamiać tych odczytów z certyfikowanymi efektami. Nie twierdzić, że równe informacje zapewniają przewagę P1 nad niezależnym active learnerem.
8. Niezależny audyt (Dinic + transakcyjny SQL + podpisany JOIN + ślady) i **27/27 odrzuconych mutacji**, w tym siedem z ponownie obliczonymi wybranymi danymi i jedna pełna symulacja fałszywego JOIN MAC + hash-chain.
9. ZIP końcowy atomowo tworzony bez nadpisania historii, Finder wskazuje wynik. Każdy STOP zatrzymuje kwalifikację i archiwizuje diagnostykę.

## Wymuszone kontrprzykłady

- Brak nowego pomiaru monitora → odmowa, mimo matematycznie poprawnego poprzedniego certyfikatu.
- Nowy wynik monitora niezgodny z poprzednią etykietą → kwarantanna bez nowego efektu.
- Stare PENDING nie może przejść; już ukończone ACK pozostaje prawdziwym zdarzeniem historycznym.
- Dwie niepowiązane domeny nie mogą być bez powodu wyłączane.
- Potwierdzenie samym MAC/hash bez niezależnej kontroli programu nie może podnieść fałszywej etykiety do dowodu.

**Zasadnicze ograniczenie:** kontrolowany dryf ukryty przed monitorem nie jest jeszcze nieznanym, niezależnym dryfem w obcym systemie. Badamy jeden z góry zdefiniowany model zmiany i ponowną certyfikację zaufanej lokalnej polityki. To nie jest pełny P1.
