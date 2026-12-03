# P1 C6T — aktywne pytanie przez checkpoint i relacja trzech współrzędnych

C6S z iMaca odebrano: SHA e154982b95701449bd25fd401993065b3be748d0500f40f80402780a35cdc564, manifest 573/573, 377 plików kodu; host Darwin. Ponowiono audyt fizycznych dowodów, 30 testów bramek i 75 falsyfikacji. C6T dodaje 13 plików, zachowując bajtowo cały poprzednik.

Dwa scenariusze uruchamiają tę samą klasę kontrolera C6T. ACTIVE: po siedmiu fizycznych podzbiorach Delta pozostają dwie hipotezy; kontroler sam wybiera nieobserwowany punkt rozbieżności z jawnego zakresu, wznawia pierwotne E1 od CP2, uzyskuje rzeczywistą odpowiedź i eliminuje niezgodną hipotezę. Odpowiedź nie jest dostarczona przez nadzorcę ani pobrana z gotowej tabeli. To aktywna próba przed publikacją naprawionej klasy, odmienna od wcześniejszego zwykłego fallbacku na żądanie użytkowe.

THREE_COORD: fizyczny węzeł ma od początku E1 inny ustalony kontrakt, a dotychczasowy język hipotez zostaje obalony. Kontroler konstruuje skończoną rodzinę z obserwowanych kontrastów w zadanym języku współczynników {-2,-1,1,2}, najwyżej trzech pól. Ustalona reguła ma postać credit + locked >= 2*stock, czyli 2*stock - locked <= credit. Nie ma dodatkowego stałego progu. Audyt wymaga trzech odrębnych pól oraz fizycznej pary kontrastowej dla każdego z nich, przy niezmienionych pozostałych polach. Reguła jest składnikiem warunku zawierającego także dotychczasowe G1 i zakres rodziców.

Łącznie: 14 podzbiorów Delta, jedno aktywne pytanie z CP2, cztery późniejsze fizyczne skutki ponownego użycia Ychild, dwa rzeczywiste SIGKILL kontrolera. Pierwszy po trwałym rozstrzygnięciu pytania, drugi po trwałym utworzeniu nowej rodziny hipotez. Usługi pozostają żywe. Pytanie aktywne i reguła trzech pól występują w dwóch osobnych epizodach tego samego kontrolera; nie deklarujemy ich wystąpienia w jednym epizodzie.

## Uruchomienie

Pobierz ZIP wydania i P1_C6T_ACTIVE_LINEAR_START_R001_20261112.sh do Downloads. ZIP pozostaje nierozpakowany. Uruchom blok poleceń z rozmowy. Wymagany jest wynik C6S w ~/implementacja_p1/do_odeslania oraz dotychczasowy Python >=3.10 w ~/Downloads/P1_GRID2OP_R016.108a_0ig/venv/bin/python. Instalator tworzy nowy katalog; nie zastępuje wcześniejszych katalogów. Finder pokazuje ZIP wyniku albo pakiet STOP z diagnostyką. Powtórzenie tej samej instalacji odmawia nadpisania istniejącego katalogu.

## Dalszy zakres

Po natywnym odbiorze C6T pozostają dwa zaplanowane bloki: zintegrowany cykl życia H (rzeczywiste pending, pusty H, późna sprzeczność) i końcowy odbiór profilu odniesienia z mapowaniem wymagań. To plan prac, bez obietnicy dokładnie dwóch paczek i bez deklaracji ukończenia pełnego P1.
