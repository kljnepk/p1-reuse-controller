# P1 C6H R001 — E1 → checkpointy → wszystkie podzbiory Δ → rzeczywisty Ychild

**Cel:** w jednym fizycznym procesie GRAPH→SQL→JOIN odzyskać mechanizmy z początku oryginalnego AS_FILED 1(a–i), na przypiętych, niezmienionych modułach R064A/FlowAdapter oraz wzmocnionych modułach C5–C6G. Nie zaczynać R064A od nowa.

**Wykonanie:** 3 nowe lokalne usługi origin; nowy fizyczny E1 z zapisem grafowego CP1/CP2/CP3 i źródłowej SQL-state. Po zmianie JOIN E2 stanowi jednoczesną zmianę 4 pól: `g.credit`, `g.amount`, `s.locked`, `s.requested`. Każdy z `2^4-1 = 15` niepustych podzbiorów jest **fizycznie opłaconym** eksperymentem JOIN, z dokładnie niezmienionymi pozostałymi polami E1. Frozen FlowAdapter wybiera najpóźniejszy legalny CP grafowy; SQL CP2/CP3 używa uprzednio zapisanego stanu. Niezmieniony składnik korzysta z *fizycznego źródłowego* E1, a nie ze zmyślonej etykiety.

**Przyczynowość:** jednostkowe zmiany kwoty i żądania dają `DENY`, ale połączenie obu daje `ALLOW` (relacja nieaddytywna). Po źródłowym błędnym użyciu starego Y1 *w izolowanym odbiorniku diagnostycznym* (nie w produkcji), rzeczywisty E2 powoduje kwarantannę starej rodziny. Kontrprzykłady rozstrzygają `16 → 4 → 2 → 1`, operator `g.credit-s.locked ≥ 28`. System zachowuje niepowiązane certyfikaty GRAPH/SQL i unieważnia stare niedostarczone wydanie JOIN.

**Wykonanie produkcyjne w zakresie testu:** po fizycznym opłaceniu źródłowych Ychild dla dwóch certyfikowanych klas ALLOW i DENY, nowy odbiorca otrzymuje przypisany Ychild na **innym stanie semantycznym** bez ponownego origin w chwili wydania. Późniejszy fizyczny origin weryfikuje oba skutki po ACK. Prośba poza certyfikowanymi klasami idzie do fizycznego fallbacku, nie do zgadywanego reuse. Dowód przedziałowy pochodzi z zaufanego, przypiętego kontraktu JOIN (nie z samego H).

**Granice:** nadal `AS_FILED PARTIAL`, a nie kompletność patentu: kontrolowana administracyjna zmiana; diagnostyczne, nie produkcyjne błędne Y1 po zmianie; skończona domena Δ=4 pól; znany certyfikator i jeden host; niepełny system nieznanych kontekstów i wersji; brak zdalnej atestacji, prywatnego heldout, niezależnego benchmarku SOTA oraz wszystkich wariantów zastrzeżeń w jednej maszynie.

**Integralność:** nowy ZIP nie nadpisuje C6G R001, R001R1, C6F, C6E ani R064A OPT. Parent C6G R001R1 pozostaje **read-only**, weryfikowany przez SHA-256 i manifest 286 plików. Każdy STOP zapisuje oddzielne świadectwo diagnostyczne; nie ponawiać pracy w tym samym katalogu.
