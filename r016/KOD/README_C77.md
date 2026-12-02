# P1 C77 — domknięcie obsługi checkpointów

Wydanie R001, 16 listopada 2026. Rodzic: natywny C76 z iMaca, ZIP
`P1_R070C78_C76_VERIFIED_OUTCOME_R001_20261116_WYNIKI.zip`, SHA-256
`890c3be6ab8b91c9f2c0d2eda505e80abfbb015629411d98b072ada4252667ec`.
Manifest rodzica ma 1837 pozycji; jego 572 pliki kodu i zasobów pozostają bez zmian.

## Cel i ustalona kolejność

Najpierw domknięcie pełnego pierwotnego P1, następnie ewentualne modyfikacje
i rozszerzenia oraz osobne badanie przewagi możliwości lub zasobów.

Pełny zestaw czynności 1–15 został odebrany 13 listopada w ograniczonym
profilu referencyjnym C6Y (GRAPH/SQL/JOIN). Ten odbiór pozostaje ważny w swoim
zakresie. Kolejne wydania przeniosły maszynę na schematy opisane danymi i
rozwinęły ich ciągły cykl. Aktualna macierz tej ścieżki wymaga domknięcia.

Tekst `AS_FILED_SOURCE_C6L.txt` porównano bajtowo z tekstem PDF z katalogu
`PODPISANE/Podpisane dokumenty` w `Patent1.zip`: zgodność pełna. Pochodzenie
i skróty zapisano w `SOURCE_SCOPE_C77.json`. Nie wykonywano kryptograficznej
walidacji podpisu ani oceny prawnego zakresu ochrony.

Istotna korekta wcześniejszej wskazówki: punkty 1(c) i 7 obejmują wykrycie
nierównoważności po użyciu wyniku i wyłączenie dotkniętej klasy. Całkowite
zapobieganie błędnym skutkom ani ich automatyczna kompensacja nie są dodatkowymi
warunkami kompletności pierwotnego P1. Przewaga kosztowa też nie jest taką bramką.
Rozszerzenie R028 pozostaje osobnym, odłożonym materiałem.

## Odtworzony brak C76

Po zapisaniu E1 rzeczywiste usługi przygotowania A i B zmieniły wersję z 1 na 2.
Żaden oryginalny checkpoint nie był już legalny. Adapter C71 zgłaszał własną
klasę `NoCheckpoint`, natomiast odziedziczony kontroler C70 przechwytywał inną
klasę o tej samej nazwie. C76 kończył proces wyjątkiem, zostawiając maszynę
w `REPAIR/SUBSETS`. Węzeł nie wykonywał niedozwolonej próby, lecz żądanie nie
otrzymywało trwałego wyniku. Reprodukcja tego błędu pozostaje w `WORK/C77/REPRO_C76`.

## Zmiana C77

Nowa klasa dziedziczy C76 i przechwytuje wyłącznie wskazany typ odmowy przy
próbie z checkpointu. Zapisuje publiczne statusy rzeczywistych usług, pierwotne
checkpointy, planowaną próbę i powiązanie z E1. Ponownie sprawdza brak legalnego
checkpointu przed uznaniem odmowy za uzasadnioną.

W jednej transakcji zapisuje `OFF_CHECKPOINT`, odwołuje uprawnienie naprawianej
gałęzi, kieruje żądanie do zwykłego fizycznego wykonania i utrwala zdarzenie
odmowy. Pozostałe klasy oraz dotychczasowe skutki pozostają bez zmian.
Nie zeruje H i nie ogłasza, że dowiedziono pustki rodziny hipotez. Zapis odmowy
jest niezmienny. Inne błędy nadal przerywają wykonanie; nie są ukrywane jako
odmowa checkpointu.

Algorytm wyboru hipotez, walidacja, monitorowanie, publikacja klas i kontrakt
wyników C76 pozostają odziedziczone. Nie dodano optymalizacji ani kompensacji.

## Próba odbiorcza

| Przypadek | Wymagane zachowanie |
|---|---|
| DEFAULT_CP2 | 15 prób z najpóźniejszego CP2, naprawa, dwa późniejsze efekty |
| EARLIER_CP1 | Zmiana wersji B odrzuca CP2; 15 prób przez wcześniejszy CP1 |
| NO_LEGAL_CP | Zmiana wersji A i B: zero prób z checkpointów, trwała odmowa, fizyczny wynik |
| RESTART_NO_CP | SIGKILL przed i po utrwaleniu odmowy; restart i dalsze powtórzenia bez duplikacji |

EARLIER_CP1 nie powoduje automatycznej migracji uprawnienia: późniejsza bramka
kontekstu C74 odmawia publikacji przy zmienionej generacji rodzica, zachowując H.
Wybór checkpointu i uprawnienie do przyszłego reuse są odrębnymi kontrolami.

Do tego wydanie wykonuje ponownie 12 znanych zadań C76 (288 żądań), dwa
scenariusze ciągłego cyklu i zmianę kontekstu podczas walidacji. W każdym z tych
19 scenariuszy uruchamiany jest rzeczywisty kontroler C77. Audyt wiąże jego kod,
starty procesów, zapis stanu i wyniki. Regresja porównuje fizyczną i przyczynową
historię z zamrożoną podstawą: 1296 TARGET, 4595 HTTP, 288 zweryfikowanych
etykiet, 274 żądania bez wykrytego błędu efektu i 14 jawnych niepowodzeń.
Te 14 niepowodzeń pozostaje; C77 nie zmienia ich w sukces.

Oczekiwany zakres awarii to 28 rzeczywistych SIGKILL: 22 w cyklu wyników,
4 w zmianie kontekstu i 2 przy nowej odmowie. Oddzielny audyt checkpointów
rekonstruuje legalność stanów oraz fizyczne dane bez importowania kontrolera,
adaptera ani usługi. Testy falsyfikacji obejmują również ponowne przeliczenie
hashy i łańcucha zdarzeń. Liczniki sprawdzonych testów zapisuje raport wynikowy.

## Co oznacza PASS i co pozostaje

PASS C77 zamyka odtworzony brak obsługi punktu 3 w aktualnej ścieżce oraz
potwierdza regresję C76. Nie jest nowym pełnym odbiorem wszystkich 24 pozycji
aktualnej maszyny. `REQUIREMENTS_SCOPE_C77.json` zachowuje jawny rejestr zakresu.

Kolejność dalszej pracy:

1. Zintegrować i zakwalifikować ACTIVE oraz CONSENSUS w aktualnej utrzymywanej
   ścieżce. Aktywne pytania z punktu 4 działają w starszym profilu; obecna klasa
   C76/C77 dopuszcza tylko CONSENSUS. To integracja już istniejącej funkcji P1.
2. Zamknąć bieżącą macierz 24 pozycji: wymaganie, funkcja, wykonany ślad,
   test odmowy i granica zastosowania; wykonać końcowy odbiór na iMacu.
3. Dopiero po tym wrócić do rozbudowy oraz przewagi możliwości i kosztu.

Nie wyliczamy procentu ukończenia z liczby paczek. Przypadki są syntetyczne,
na jednym hoście, ze skończonym językiem H i zaufanymi usługami. Blokada w Pythonie
nie jest izolacją systemową. Regresja wykorzystuje znane wejścia, a nie nowy heldout.

## Uruchomienie

Pobierz `P1_C77_JEDEN_PLIK_R001_20261116.sh` do Downloads i uruchom poleceniem
sprawdzającym SHA-256. Potrzebny jest Python 3.10 lub nowszy i wynikowy ZIP C76
w `~/implementacja_p1/do_odeslania`. Starter zawiera cały nowy kod i nie pobiera
zależności. Obsługuje rzeczywistą ścieżkę macOS `/private/var` oraz spacje.

Tworzy osobny etap `P1_R070C79_C77_CHECKPOINT_COMPLETION_R001_20261116`.
Nie nadpisuje wcześniejszych etapów. Po wyniku wskazuje ZIP w Finderze;
przy odmowie zachowuje pełny `STOP_PELNE.zip`. Wykonanie lokalne Linux oraz
natywne wykonanie Darwin są odrębnymi świadectwami.
