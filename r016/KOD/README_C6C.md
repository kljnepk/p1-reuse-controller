# P1 C6C — transfer przyczynowego mechanizmu do transakcji SQL

To **pierwszy laboratoryjny test drugiego workflow**, nie dowód uniwersalnego silnika. Jako źródło grafowe zachowuje niezmieniony, natywnie zweryfikowany C6B (SHA przypięty); **nie powtarza** grafowego origin. Nowy, fizyczny origin SQL wykonuje rzeczywiste transakcje na osobnym magazynie SQLite przez lokalny serwer HTTP.

Causal E1/E2 używa identycznego starego podpisu `stock - reserved - requested`, lecz różnego `locked`, z rzeczywiście skonsumowanym błędnym Y1 w izolowanym odbiorniku diagnostycznym przed obliczeniem E2. CP3 (tylko `requested`) wznawia sam origin; CP2 (zmiana `locked`) odbudowuje stan przygotowany. Adaptacyjne H i rodzina 2→1 sterują potomkami oraz zmianą rewizji; *nie autoryzują* samodzielnie reuse — konieczny osobny certyfikat przedziałowy dla przypiętej implementacji SQL.

Dwa dostarczone wyniki są semantycznie nowe i są sprawdzane fizycznym SQL dopiero po ACK. Stare niedostarczone uprawnienie jest anulowane, a stare certyfikaty cofnięte. Drugi tenant grafowy pozostaje integralnym, nietkniętym artefaktem rodzicielskim.

## Granice naukowe
- Jedna nowa domena SQL + źródłowy graf z wcześniejszego natywnego C6B, **nie dwa nowe live workflow w C6C**.
- Częściowo nowy adapter SQL, nie identyczny binarny kernel wszystkich domen; porównanie architektur wymaga przyszłego ujednolicenia.
- Znany kontrakt SQL w certyfikatorze, zaufany pojedynczy host; brak certyfikacji dowolnej obcej usługi.
- Skończone, jawne operatory H; brak otwartej syntezy każdego programu.
- Niezależny audyt offline nie jest formalnym dowodem kompletności P1 ani przewagi nad stanem techniki.
