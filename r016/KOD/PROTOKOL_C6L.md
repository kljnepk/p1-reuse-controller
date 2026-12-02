# C6L R001 — prerejestracja integracji C6H + C6J + C6K

Data wydania: 7 listopada 2026. ID: `P1_R070C6N_C6L_PERSISTENT_CAUSAL_CONTROLLER_R001_20261107`.

## Pytanie
Czy połączenie diagnostycznych prób E1/Δ, obserwacyjnego monitora i odbiorcy pilnującego generacji może samodzielnie obsłużyć dwa kolejne cykle naprawy oraz wznowić kontroler po dwóch awariach, bez przepisywania procedury naprawy dla kolejnej historii?

## Zamrożona baza
Natywny C6K: SHA-256 `cfe9e33dd798d47c27e8e56c89c9e89088f735a55b145c74e3305d3b0e4b4bf5`, 321 plików manifestu, 286 źródeł kodu. Wszystkie źródła odziedziczone mają pozostać bajtowo niezmienione.

## Rozdzielenie ról
`RUN_C6L.py` inicjuje usługi, umieszcza wejścia w kolejce, administracyjnie zmienia badaną politykę i przerywa kontroler w ustalonych oknach testowych. Nie dostarcza wynikowej H, listy podzbiorów Δ ani kolejności kroków naprawy.

`CONTROLLER_C6L.py` wybiera przejścia i sondy wyłącznie z bazy, obserwacji i zadeklarowanego języka. Nie importuje serwera polityki ani administratora. Podstawowy pomiar kontrolny i przestrzeń sond są jawnie skonfigurowane; nie twierdzimy, że odkryto optymalny monitoring.

`ProofJoin` sprawdza konkretny kontrakt znanego programu. Generacja użyta do wiązania dowodu pochodzi z płatnej podpisanej odpowiedzi, nie z odpowiedzi administratora. To zaufany, jawny tryb certyfikacji — nie informacyjna izolacja całego kontrolera od wiedzy o programie.

## Kryteria odbioru
1. 56 testów wstępne stanu i odmów bez sieci. Odrębnie pełny przebieg fizyczny. Test odmowy starego dowodu przy nowej generacji lease, nawet gdy etykieta canary pozostała zgodna, należy do testów czystych, nie nowej fizycznej zmiany scenariusza.
2. Jedna baza, pięć uruchomień tego samego kontrolera. Dwa zakończenia to rzeczywisty SIGKILL `-9`.
3. Przy pierwszej naprawie kontroler sam wylicza cztery pola Δ i wykonuje wszystkie 15 niepustych podzbiorów, zachowując dopełnienie E1; przy drugiej — jeden podzbiór i dodatkowy rozstrzygacz. Zapisana przed awarią próba nie jest opłacana ponownie.
4. Odkryte relacje pochodzą z obserwacji. H po pierwszej zmianie: 4→2→1; po drugiej: 2→1. Płatne walidacje ALLOW i DENY występują przed publikacją naprawy.
5. Cztery nowe trwałe skutki JOIN mają źródła Ychild, aktualne świadectwa, nieidentyczne semantycznie wejścia i późniejsze fizyczne kontrole. Odbiorca wykonuje pięć żądań commit, ale tylko cztery skutki: jedna próba jest odzyskaniem tego samego zlecenia po SIGKILL i po zmianie generacji.
6. Jawny płatny fallback poza zakresem oraz odrzucenie błędnego schematu bez origin. Rodziny GRAPH/SQL zachowane poza dotkniętą gałęzią.
7. Niezależny audyt rekonstruuje graf (Dinic), SQL, podpisy JOIN i lease, pełne próby Δ, kandydatów H, kolejność walidacja/publikacja, zakresy certyfikatów, sekwencję remote commit → lokalny ACK → kontrola i niezmienność zapisanych prefiksów zdarzeń po restarcie.
8. Wszystkie zaplanowane 37 mutacji muszą zostać odrzucone; 9 obejmuje ponowne przeliczenie wybranych hashy/MAC/łańcuchów. Błąd przygotowania mutacji nie jest uznawany za jej poprawne odrzucenie.

## Stan naukowy
`ASFILED=PARTIAL_NOT_FULL_P1`. Jest to integracja trwałego kontrolera, a nie ostateczne zamknięcie wszystkich wariantów zastrzeżeń. Początkowy bootstrap domen, znane programy w certyfikatorze, niepełne warunki restartu całego hosta oraz niewyczerpane warianty klas/kontekstów są oddzielnie wykazane w mapie. Nie otwieramy prywatnego heldout i nie prowadzimy w tej edycji benchmarku przewagi.
