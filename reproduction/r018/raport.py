def report(d,host):
    simple=d['sql']['simple'];expanded=d['sql']['expanded'];pol=d['polityka'];off=d['dostep']
    sampled=pol['zmiana_long/P1_post3'];before=pol['zmiana_long/P1_before']
    other=pol['zmiana_long/CACHE_fresh_seen']
    name={'simple':'Prosty','expanded':'Rozszerzony'}
    out=['# P1 R018. Diagnoza błędu i próba zastosowania w testach integracyjnych',
         '',f'Wykonanie **{host}**. Bazą jest P1_ODCZYT_R016. Badamy pełny kontroler, jego rzeczywiste odczyty oraz zapisy u odbiorcy. Na potrzeby SQL do tymczasowej kopii podłączono nową usługę i uaktualniono sumę identyfikującą jej kod. Kod wyboru hipotez, naprawy i obsługi klienta pochodzi z R016.',
         '','## 1. Dlaczego klient dostał 94 zamiast 95','',
         'Uruchomiliśmy dwa światy z identycznym strumieniem 24 żądań. Po ukrytej zmianie parser inaczej interpretuje pojedynczą pisownię liczby. Przed decyzją dla q03-long algorytm sprawdził pisownię 94.0. W obu światach fizyczna odpowiedź brzmiała 94. Klient zażądał 94.000. Ta pisownia dawała wtedy 94 w pierwszym świecie i 95 w drugim. Do chwili wydania odpowiedzi historia istotnych żądań, obserwacji i wysyłek w każdej klasie była taka sama. Test porównuje ją w kolejności dla każdego klienta oraz klasy i dopuszcza niezależną kolejność inicjalizacji dwóch klas.',
         '','| Tryb po ukrytej zmianie | Trafne odpowiedzi końcowe | Błędne wysyłki początkowe | Błędne późniejsze wysyłki | Wywołania parsera |',
         '|---|---:|---:|---:|---:|']
    for title,x in [('P1, kontrola okresowa',sampled),('P1, sprawdzenie przed wydaniem wyuczonego wyniku',before),('Pamięć po normalizacji z odświeżaniem znanych pisowni',other),('Bezpośredni parser',pol['zmiana_long/DIRECT'])]:
        out.append(f"| {title} | {x['correct']}/24 | {len(x['initial'])} | {len(x['later'])} | {x['target']} |")
    out+=['','Przy identycznych obserwacjach program wydający tę samą odpowiedź pomyli się w jednym z dwóch światów. Bezwarunkowa gwarancja wymaga nowej informacji, np. sprawdzenia dokładnego wejścia lub wiarygodnej wersji obejmującej całą zależność. Można też wstrzymać odpowiedź. W R016 opcja sprawdzania przed wydaniem dotyczy wyuczonej reguły. Pierwsze użycie Y1 nadal wysyła wartość przed uzyskaniem Y2. Osobny test R016 wcześniej potwierdził naprawialną usterkę R015, która pozostawiała starą regułę aktywną po odczytaniu sprzecznej wartości.',
          '','## 2. Czy P1 potrafi wyjaśnić, dlaczego integracja przestała działać','',
          'Zbudowaliśmy dwa generatory wykonujące rzeczywiste zapytania UNION ALL w SQLite. Generator prosty dodaje jeden człon na każdą jednostkę pola prawego. Drugi dodaje dwa. Kontroler zna publiczne pola i dostaje etykietę powodzenia. Konfiguracja generatora pozostaje po stronie usługi. Limit ma praktyczne znaczenie np. w testach oprogramowania składającego zapytania z kilku fragmentów. W stanowisku pozostawiamy mały budżet poprzez dopełnienie zapytania stałymi członami. To kontrolowana integracja. Wartości 1 i 2 wybraliśmy celowo, obie mieszczą się w języku hipotez P1.',
          '','| Generator | Reguła odkryta po błędzie | Trafność reguły na odłożonych trójkach | Trafność klasycznego modelu na tych samych obserwacjach | Samodzielny klasyczny algorytm aktywny, odczyty do diagnozy |',
          '|---|---|---:|---:|---:|']
    for layout,x in d['sql'].items():
        m=x['summary'];p=m['P1_rule'];c=m['affine'];k=x['classic_active'];w,cut=m['models'][0]
        out.append(f"| {name[layout]} | lewa + {w[1]} × prawa ≤ budżet | {p['correct']}/{p['total']} | {c['correct']}/{c['total']} | {k['queries']} |")
    out+=['','W obu generatorach P1 użył 71 wywołań w fazie nauki i wykonał siedem prób z różnymi podzbiorami zmienionych pól. W każdym przebiegu zachował jedną błędną wysyłkę początkową. Po nauce na 27 nowych sformatowanych żądaniach wewnątrz zakresu wydał trafny wynik przed pierwszym fizycznym odczytem tej dokładnej współrzędnej. W każdej serii później go sprawdził. Łącznie 54/54 w rzeczywistym kontrolerze.',
          '','Oddzielny test diagnostyczny zamraża regułę, a następnie przewiduje odpowiedzi dla 198 nowych trójek spoza siatki treningowej na każdy generator. Każdą sprawdzono przez niezależne wykonanie SQLite. Liczba trafień 396/396 dotyczy zastosowania reguły poza kontrolerem. W systemie produkcyjnym te wartości wykraczałyby poza zadeklarowany zakres. Są to dwa testy po 198, obejmujące te same współrzędne dla dwóch generatorów.',
          '','Pamięć dokładnych trójek wstrzymała odpowiedź 396 razy. Klasyczny model nierówności dysponujący tymi samymi etykietami poprawnie rozpoznał komplet. Samodzielny klasyczny algorytm również poprawnie przewidział wszystkie 396 wyników po 11 i 10 odczytach uczących. Oba klasyczne modele dostały trzy zmieniające się pola i odpowiedni język zależności. Samodzielny algorytm wybierał odczyty po podziale głosów hipotez i wykonywał SQLite bez warstwy usług. Liczniki nauki nie mierzą różnicy czasu równoważnych wdrożeń. Znając wygenerowane SQL oraz limit, programista może też bezpośrednio policzyć człony.',
          '','## 3. Gdy parser chwilowo nie może liczyć','',
          'Dla nowej dokładnej pisowni czasowo odcięto dostęp badanego procesu do prywatnych danych potrzebnych do wykonania parsera. Odbiornik wartości z pamięci oraz protokół sterujący działały. Po przywróceniu danych każda metoda została wznowiona z tym samym identyfikatorem. Próba dotyczy wyłącznie tego rodzaju niedostępności.',
          '','| Metoda | Odpowiedź w chwili niedostępności | Nieudane fizyczne odczyty | Wartość po przywróceniu |','|---|---|---:|---:|']
    for n in ('P1_post3','CACHE_fresh_seen','P1_before','DIRECT'):
        v=off[n]
        status='94' if v['available'] else 'brak odpowiedzi'
        out.append(f"| {n} | {status} | {v['failed_reads']} | {v['after_restore']:g} |")
    out+=['','W obu trybach P1 przed wydaniem potrzebował wyniku monitorującego z węzła. Uporządkowana pamięć klasyczna mogła oddać 94. Stałość źródła w tej próbie zweryfikowano po przywróceniu. W próbie ukrytej zmiany taka sama polityka klasyczna dała błędną odpowiedź.',
          '','## 4. Znaczenie dla zgłoszenia','',
          'Pomiary potwierdzają działanie diagnostyczne. W testowanym układzie przewagę nad pamięcią konkretnych wejść dało wyprowadzenie reguły. Względem porównanych silniejszych metod nie wykazano przewagi w trafności. Nie badaliśmy czasu diagnozy przez programistę ani wartości komercyjnej wdrożenia.',
          '','W zastrzeżeniach 1–2 publikacji WO2014074163A1 opisano ustalanie obszaru wejść, w którym funkcja zachowuje się powtarzalnie, i użycie takiej wiedzy dla nowego wejścia. Praca A. Zellera z 2002 r. badała różnice stanów dwóch przebiegów przez kolejne zmienione wykonania. Kandydatem do szczegółowego porównania jest połączenie śladu E1, podstawień wybranych różnic, rzeczywistych wywołań ze wznowienia, wyprowadzenia wielopolowego warunku i lokalnej wymiany klasy przy zachowaniu sąsiadów. To wstępny przegląd dwóch bliskich źródeł. Ocena nowości i poziomu wynalazczego całej kombinacji wymaga pogłębionego badania stanu techniki.',
          '','- [UPRP, warunki zdolności patentowej](https://uprp.gov.pl/pl/przedmioty-ochrony/wynalazki-i-wzory-uzytkowe/wynalazki-i-wzory-uzytkowe-informacje-podstawowe/zdolnosc-patentowa-i-zdolnosc-ochronna)',
          '- [WO2014074163A1, zastrzeżenia 1–2](https://patents.google.com/patent/WO2014074163A1/en#claims)',
          '- [Andreas Zeller, Isolating Cause-Effect Chains from Computer Programs, 2002](https://issta.cispa.saarland/papers/fse2002/?lang=en)',
          '- [SQLite, limit liczby członów zapytania złożonego](https://www.sqlite.org/limits.html#max_compound_select)',
          '','## Następny pomiar','',
          'Odpowiednim kolejnym sprawdzianem jest rzeczywista regresja integracji zgłoszona przez inny zespół. Miarami byłyby poprawność podanego warunku, liczba działających przypadków, które można utrzymać, i czas człowieka do potwierdzenia diagnozy. Jeśli wymaganiem jest brak błędnych skutków u odbiorcy, pierwszy wynik Y1 trzeba potraktować jako próbny w odizolowanym odbiorniku albo wstrzymać jego zewnętrzne zatwierdzenie do uzyskania wyniku referencyjnego. Taka organizacja wymaga osobnego testu i osobnego porównania ze zgłoszeniem.',
          '']
    return '\n'.join(out)
