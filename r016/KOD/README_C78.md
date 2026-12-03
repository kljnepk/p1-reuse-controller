# P1 C78 — ACTIVE i CONSENSUS w aktualnym kontrolerze

Wydanie R001 z 17 listopada 2026. Rodzic: wynik C77 z iMaca,
`P1_R070C79_C77_CHECKPOINT_COMPLETION_R001_20261116_WYNIKI.zip`, SHA-256
`cefbb6b10dd048ce7ec8b40c7bd0208a992cf0edb6d7a1d81281a8bdae9b4f46`.

## Odbiór C77

Sprawdzono 2020 pozycji manifestu i dokładną zgodność wszystkich 593 plików
kodu i zasobów z wydaniem. Ponownie wykonano pięć audytów zapisanych danych:
checkpointów, regresji, ciągłego cyklu, kontekstu i końcowego powiązania
źródeł z rzeczywistymi procesami. Każdy odtworzył raport bajtowo. Dane pochodzą
z Darwin; ponowny audyt odbył się offline na Linux i nie jest nowym wykonaniem
testów na iMacu. C77 przyjęto w zakresie obsługi checkpointów i regresji.

## Zakres C78

Pierwotny punkt 4 P1 obejmuje fizyczne pytania rozstrzygające spór między
hipotezami. Funkcja istniała w starszym profilu. C71–C77 dopuszczały w ciągłym
cyklu tylko CONSENSUS. C78 integruje oba tryby w jednym aktualnym kontrolerze.

W CONSENSUS zachowane są dotychczasowe reguły: wiele hipotez może pozostać,
a użycie wyniku wymaga ich zgodności dla konkretnego wejścia. W ACTIVE
kontroler dobiera nieobserwowane wcześniej punkty, w których hipotezy przewidują
różne wyniki. Wybiera największy mniejszy obóz głosów, z deterministycznym
rozstrzygnięciem remisu przez kanoniczny zapis współrzędnych. Fizyczną próbę
wykonuje z legalnego checkpointu oryginalnego E1 i usuwa hipotezy niezgodne
z otrzymanym wynikiem. Nie otrzymuje prywatnej reguły usług.

`INIT_C78.py` zastępuje łańcuch konstruktorów C71–C77, aby dopuścić oba tryby.
Konstruktor jądra C70, metody cyklu, walidacji C74, wyniki C76 i obsługa
checkpointów C77 pozostają odziedziczone. Źródła rodzica nie są edytowane.
Nowy konstruktor zapisuje osobne powiązanie C78 z kodem i zadeklarowanym trybem;
nie podszywa się pod natywne uruchomienie starszego kontrolera. Starsze
rekordy powiązań dokumentują odziedziczone warstwy. Odbiór wymaga rzeczywistych
startów C78 i ich zgodności z zapisami wszystkich warstw.

Plan pytania jest trwały i niezmienny. Odpowiedź fizyczna jest utrwalana przed
zastosowaniem filtra. Aktualizacja H, liczników, dowodów, zdarzenia oraz zapisu
odpowiedzi jest jedną transakcją. Restart odtwarza ten sam plan i nie dodaje
drugiej odpowiedzi. Brak legalnego checkpointu albo wyczerpanie budżetu
pytań prowadzi do jawnego wyłączenia gałęzi oraz wykonania fizycznego;
zachowany zbiór H nie jest ogłaszany pustym.

## Wykonane scenariusze

| Zestaw | Zakres |
|---|---|
| ACTIVE_BASIC | 5 hipotez → dwa pytania fizyczne → jedna hipoteza; walidacja i dwa późniejsze użycia |
| ACTIVE_RENAMED | Inne nazwy i skale pól, ponowna synteza i rozstrzyganie pytań |
| ACTIVE_RESTART | SIGKILL po planie, po fizycznej obserwacji, po filtrze i po zdalnym efekcie |
| ACTIVE_NO_CP | Zmiana wersji A i B po planie; odmowa bez wykonania pytania, restart przed/po zapisie odmowy |
| ACTIVE_BUDGET | Zerowy budżet; zachowane H, trwała odmowa, restart |
| ACTIVE_LATE | Późniejszy rzeczywisty błąd po użyciu wyniku, kwarantanna, eliminacja H i anulowanie dwóch niewysłanych efektów |
| ACTIVE_CONTEXT | Zmiana generacji kontekstu i anulowanie dwóch niewysłanych efektów |
| CONSENSUS | 12 zadań C76, cztery przypadki C77, dwa przypadki cyklu i zmiana kontekstu podczas walidacji |

W siedmiu scenariuszach ACTIVE powstaje 12 planów: 11 uzyskuje fizyczne
odpowiedzi, jeden kończy się odmową checkpointu. Osobno występuje jedna
odmowa budżetu przed planowaniem pytania. Razem badamy 26 scenariuszy,
42 rzeczywiste SIGKILL, 59 falsyfikacji dowodów i 30 testów działania bramek.
Wszystkie scenariusze uruchamiają ten sam aktualny kontroler C78.

Audyt pytań rekonstruuje H i wybór kolejnego punktu niezależnie od produkcji.
Sprawdza podpisane odpowiedzi rzeczywistych usług, oryginalne checkpointy,
zmianę obu reprezentacji wejścia, kolejność plan–obserwacja–filtr, granice
awarii, późniejsze skutki i niepowielanie zapisów po restartach. Spośród
22 nowych falsyfikacji 15 ponownie oblicza skróty i łańcuch zdarzeń.

Regresja CONSENSUS zachowuje dokładną projekcję fizycznej i przyczynowej
historii wszystkich 12 zadań: 1296 TARGET, 4595 HTTP, 288 zweryfikowanych
etykiet oraz 14 jawnych niepowodzeń efektu. C78 nie zamienia tych niepowodzeń
w sukcesy i nie dodaje kompensacji.

## Granice odbioru i dalsza kolejność

PASS C78 oznacza przyjęcie integracji ACTIVE i CONSENSUS w zadeklarowanym
profilu. Nie jest końcowym odbiorem 24 pozycji całego aktualnego P1. Macierz
zakresu znajduje się w `REQUIREMENTS_SCOPE_C78.json`.

Po natywnym C78 kolejnym krokiem jest końcowa macierz: każde wymaganie
pierwotnego zgłoszenia, bieżący kod, wykonany ślad, test odmowy i ograniczenia.
Dopiero po tym wracamy do rozszerzeń oraz osobnego badania przewagi możliwości
i zasobów. Historyczny odbiór referencyjny C6Y pozostaje zachowany.

Testy wykorzystują znane, syntetyczne schematy i skończony język hipotez.
ACTIVE usuwa spory w zadeklarowanej domenie reprezentantów, co nie stanowi
dowodu uniwersalnej równoważności usług. Jest to jeden host, zaufane usługi
i strażnik w Pythonie, bez izolacji systemowej. Nie ma nowego heldoutu ani
twierdzenia o przewadze kosztowej czy przewadze możliwości. Lokalne wykonanie
Linux i przyszłe natywne wykonanie Darwin są oddzielnymi świadectwami.

## Uruchomienie

Pobierz `P1_C78_JEDEN_PLIK_R001_20261117.sh` do Downloads. Uruchom go poleceniem
sprawdzającym SHA-256. Potrzebny jest Python 3.10+ oraz powyższy ZIP C77
w `~/implementacja_p1/do_odeslania`. Starter zawiera cały nowy kod, pracuje
offline na usługach localhost i tworzy oddzielny katalog etapu.

Po zakończeniu wskazuje wynikowy ZIP w Finderze. Błąd po utworzeniu etapu
zachowuje pełną diagnostykę w `STOP_PELNE.zip`. Istniejące etapy i wyniki nie są
nadpisywane. Starsze nazwy statusów w części audytów regresji są zachowane;
audyt C78 sprawdza, że procesy i źródła dotyczą faktycznie aktualnego kontrolera.
