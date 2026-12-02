# P1 C6I — protokół prerejestrowany

## Pytanie falsyfikowalne
Czy już dostarczone, kiedyś poprawne Ychild zostaje wykryte jako nieaktualne po kontrolowanej zmianie JOIN, bez retroaktywnego przepisywania historii, bez zbędnego odwołania GRAPH/SQL i bez dopuszczenia starego `PENDING` do odbiorcy?

## Bramy
- Parent C6H natywny SHA: `cf54a49f49db62e47413ace329b237562aec47c2eccc515743df8c2e0733238e`; manifest 290 plików, 254 źródła. Żaden historyczny origin nie jest ponawiany.
- Stare `Y1` `ALLOW` wykorzystywane przez Ychild na innym, **w tej chwili poprawnym** punkcie fazy 0; fizyczny origin nie jest wykonywany w chwili dostarczenia. ACK trwały.
- Jeden kontrolowany, podpisany flip polityki JOIN. Stary certyfikat rev1 ma zostać odrzucony przez nową wersję proof **przed fizycznym testem późnym**.
- Późny origin na *identycznym* punkcie starego ACK zwraca `DENY`, gdy poprzednio poprawne było `ALLOW`. Rozdzielić stary poprawny ACK od późniejszej niezgodności.
- Po późnym wykryciu, fizyczna kwarantanna certyfikatów JOIN i oczekującego wydania; nie naruszać aktywnych rodziców GRAPH i SQL.
- Odnowiona rodzina 16→4→2→1 z płatnym kontrastem grafowym, SQL i niezależną walidacją. Nowa rewizja 3 wystawia dwóch nowych Ychild, potem 2 fizyczne postchecki, a poza certyfikatem fizyczny fallback.
- Niezależny audyt: 25 świadectw grafowych przeliczonych Dinicem, 24 podpisane SQL, 11 podpisanych JOIN, podpis administracyjny, źródła i certyfikaty, 56 punktów zakresowych, 102 zdarzenia w łańcuchu oraz chronologia ACK→flip→fence→post→quarantine→repair→new ACK.
- 26 mutacji, w tym 7 ze spójnym przeliczeniem wybranych podpisów lub hashy, musi zostać semantycznie odrzuconych. Każde nieprzewidziane wyjście = STOP.

## Granice
Wyłącznie kontrolowana zmiana administracyjna, znana zaufanemu certyfikatorowi. Nie jest to dowód automatycznego wykrywania dowolnej ukrytej modyfikacji środowiska, ani odporności na dowolną awarię, ani przewagi nad najlepszym znanym rozwiązaniem. Specyficzna skończona gramatyka H i skończony proof. Nie są zrealizowane wszystkie warianty AS_FILED 1–15 w tym jednym przebiegu.
