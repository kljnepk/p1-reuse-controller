"""Human-readable ledger of the measurements on the host named in the result."""
from plan_r015 import WORLDS
NAMES={'P1_post3':'P1 · kontrola po wysłaniu','CACHE_post3':'Pamięć lokalna · kontrola po wysłaniu',
       'P1_before':'P1 · kontrola przed wydaniem','CACHE_before':'Pamięć lokalna · kontrola przed wydaniem','DIRECT':'Bezpośrednio',
       'CACHE_fresh_seen':'Pamięć lokalna · odśwież znane'}
WORLDS_PL={'staly':'Bez zmiany','zmiana_long':'Zmiana opcji długiej','zmiana_short':'Zmiana opcji krótkiej'}
def secs(ns):
    return f'{ns/1e9:.3f}'.replace('.',',')
def render(record):
    s=record['summary'];env=record['environment']
    out=['# P1 R015. Wynik porównania na tym komputerze','',
         f"System {env['host']}, architektura {env['arch']}, Python {env['python']}, SQLite {env['sqlite']}.",
         '', 'Każdy wariant otrzymał ten sam strumień 24 żądań. Po sześciu żądaniach źródło danych pozostawało stałe albo zmieniała się jedna pisownia w jednej klasie. Opcja długa zmieniała wartość 94 na 95 dla dokładnego napisu 94.000, a krótka 101 na 102 dla 101.000. Program klienta nie dostawał powiadomienia. Każda metoda zapłaciła także za cztery te same obserwacje początkowe.',
         '', '## Pomiar pierwotny','',
         '| Świat | Metoda | Poprawne końcowe / 24 | Błędy przy nauce | Błędne późniejsze dostawy | Każde wykonanie parsera | Czas całej serii, s | Mediana odpowiedzi, s | 95. percentyl odpowiedzi, s |',
         '|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for w in WORLDS:
        for m in ('P1_post3','CACHE_post3','P1_before','CACHE_before','DIRECT'):
            v=s['worlds'][w]['methods'][m]
            out.append(f"| {WORLDS_PL[w]} | {NAMES[m]} | {v['correct']} | {v['initial_wrong']} | {v['late_wrong']} | {v['target']} | {secs(v['median_total_ns'])} | {secs(v['median_request_ns'])} | {secs(v['p95_request_ns'])} |")
    out+=['','Źródłem kosztu jest wspólny dziennik wykonań rzeczywistego parsera. Mediana czasu całej serii obejmuje uruchomienie kontrolera na pustym stanie i obsługę 24 żądań. Dla każdej komórki są cztery świeże wykonania. We wszystkich wariantach klient uruchamia proces Pythona dla każdego żądania. P1 dodatkowo uruchamia proces wykonujący właściwą klasę. Uruchomienie trzech wspólnych usług zestawiono osobno w JSON. Można tam też znaleźć wszystkie pojedyncze czasy, zapytania A i B, liczbę wywołań HTTP i wyniki każdego klienta.','',
          '## Różnice czasów w tych samych blokach','','Dodatnia różnica oznacza, że P1 potrzebował więcej czasu. W kolumnach podano P1 minus klasyczna pamięć z taką samą polityką kontroli.','',
          '| Świat | Polityka | Różnice czterech bloków, s | Mediana różnicy, s | Bloki z krótszym czasem P1 / 4 |',
          '|---|---|---|---:|---:|']
    for w in WORLDS:
        for m,pol in [('post3','Po wysłaniu'),('before','Przed wydaniem')]:
            a=s['worlds'][w]['paired'][m];diffs=' / '.join(secs(v) for v in a['paired_ns'])
            out.append(f"| {WORLDS_PL[w]} | {pol} | {diffs} | {secs(a['P1_minus_CACHE_median_paired_ns'])} | {a['P1_faster_blocks']} |")
    out+=['','## Co dawało ponowne odczytanie znanych argumentów','',
          'W osobnej próbie klasyczna pamięć sprawdza na nowo argument, który już kiedyś fizycznie odczytała. Druga próba zmienia wyłącznie dwie pisownie występujące na początku. Zmieniona pisownia pojawia się wtedy po raz pierwszy dopiero po zmianie danych. Te doświadczenia zaplanowano po pierwszej parze technicznej i pokazano oddzielnie. Każdy dodatkowy wiersz pochodzi z pojedynczego przebiegu.','',
          '| Świat | Kolejność | Metoda | Poprawne końcowe / 24 | Błędne początkowe | Błędne późniejsze | Wykonania parsera |',
          '|---|---|---|---:|---:|---:|---:|']
    for name,a in s['supplement'].items():
        w,m,v=name.split('/');variant='Pierwotna' if v=='fixed' else 'Wcześniej nieodczytany zapis'
        out.append(f"| {WORLDS_PL[w]} | {variant} | {NAMES[m]} | {a['correct']} | {a['initial_wrong']} | {a['late_wrong']} | {a['target']} |")
    out+=['','## Czy druga klasa mogła obsłużyć klienta podczas naprawy','',
          '| Kolejność | Metoda | Czy nastąpiło zatrzymanie naprawy | Odpowiedź zdrowej klasy w czasie zatrzymania |',
          '|---|---|---|---|']
    for name,a in s['pauses'].items():
        v,m=name.split('/');variant='Pierwotna' if v=='fixed' else 'Wcześniej nieodczytany zapis'
        answer=f"{float.fromhex(a['value']['binary64']):g}, bez wykonania parsera dla tych argumentów" if a['entered'] else 'Próba równoległości nie nastąpiła'
        out.append(f"| {variant} | {NAMES[m]} | {'Tak' if a['entered'] else 'Nie, żądanie zakończyło się po fizycznym odczycie'} | {answer} |")
    out+=['','Przy zatrzymaniu P1 kwarantanna uszkodzonej klasy była już trwała, a naprawa czekała na dalsze wykonanie. W klasycznej pamięci proces nadal trzymał lokalną blokadę przed zwróceniem odpowiedzi, po zapisaniu wycofania reguły, wpisu dokładnego i wyniku. Zdrowa klasa wykonuje się w obu porównywanych chwilach.','','## Znaczenie wyniku','',
          'Wcześniejsza błędna dostawa jest oddzielona od końcowej odpowiedzi. Późniejsza poprawna odpowiedź jej nie cofa. Przy ocenie korzyści należy porównywać metody z uwzględnieniem obu rodzajów błędów i wszystkich odczytów. W tym doświadczeniu śledzimy pojedynczy wybrany parser, dwie jawnie wyodrębnione klasy i kontrolowaną zmianę danych w jednym procesie. Ocena innych obciążeń wymaga ich pomiaru.']
    return '\n'.join(out)+'\n'
