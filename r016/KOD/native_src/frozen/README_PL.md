# R062A — pierwszy pilot pełnego kosztu cyklu P1

**Nowe badanie, 20.10.2026.** R061A i R060C są zamknięte, nie uruchamiamy ich ponownie.
To instrumentowany, lokalny pilot porównawczy na dwóch generowanych sieciach, nie
uniwersalny werdykt o wynalazku, test produkcyjny ani próba ślepa po niezależnym doborze.

## Pytanie i hipoteza falsyfikowalna
Czy konkretna zintegrowana konfiguracja P1, zaczynająca od pustego rejestru i płatnych
źródeł E1/EA, ma niższy łączny koszt obsługi ustalonego strumienia niż sensowne metody
odniesienia, przy zerowej liczbie błędnych wyników faktycznie wydanych odbiorcy?
Dodatkowo: ile rzeczywiście zmienia wznowienie prób z checkpointu zamiast od początku?

## Obciążenie
Dwie skierowane sieci wielowarstwowe: 133 wierzchołki / 723 krawędzie oraz
389 wierzchołków / 2211 krawędzi. Zmieniają się dwie przepustowości wejściowe,
włączenie drugiego dopływu i zapotrzebowanie. Sieć ma wspólną przepustowość wyjściową.
Ziarna, wszystkie krawędzie, wartości i kolejność zadań są zapisane w WORKLOAD.json.
Topologie są **skonstruowane i strukturalnie regularne**: nie udajemy śladu produkcyjnego.
Nie ma sleep, pustych pętli opóźniających, powtarzania solvera dla pozornego kosztu,
ani podmiany origin na gotową etykietę. Mierzony solver to implementacja Dinitza
na listach sąsiedztwa. Audytor używa osobnej implementacji Edmondsa–Karpa oraz
sprawdza świadectwa przepływ/przekrój. NetworkX nie jest instalowany ani importowany.

Każde z 14 ramion (7 metod × 2 sieci) zaczyna w NOWYM procesie, bez starych klas,
checkpointów ani cache. Płaci za dwa źródła i 192 późniejsze żądania.
Strumień zawiera powtórzenia dokładne, zmiany samego zapotrzebowania i nowe kombinacje.
To 2716 zleceń zadania łącznie ze źródłami, nie tyle niezależnych danych statystycznych.
Kolejność metod jest z góry wylosowana, a dla drugiej sieci odwrócona; nie usuwa to
całkowicie wpływu pracy innych procesów. Nie uruchamiaj równocześnie nowych ciężkich
eksperymentów. Pakiet NIE przerywa innych projektów ani procesów użytkownika.

## Ramiona
* ORIGIN: za każdym razem cały proces czterech usług.
* EXACT_CACHE: dokładny klucz wszystkich danych/kontekstu poza identyfikatorem żądania.
* PREPARED_CERT_CACHE: mocny baseline z dostępem do grafu i opłaconych certyfikatów;
  ponownie używa topologii, wartości przepływu przy tych samych pojemnościach,
  wykonalnych przepływów jako dolnych ograniczeń i przekrojów jako górnych ograniczeń.
  Ma więcej informacji niż P1. Raport rozdziela ten wariant WHITE-BOX od label-only.
* VERSION_SPACE: bezpośrednia, pasywna eliminacja kandydatów, osobno w dwóch regionach;
  nie importuje kontrolera P1 ani jego kompilatora, używa tego samego deklarowanego języka.
* P1_SINGLE: pierwsza rodzina adaptacyjna; druga jednomyślna; próby z checkpointu.
* P1_BQC: obie rodziny jednomyślne; próby z checkpointu.
* P1_SINGLE_FULL: kontrola bez wznowienia; identyczne próby, ale od początku procesu.
  Audyt wymaga zgodności zapytań, odpowiedzi i końcowego H z P1_SINGLE.

## Co płaci P1
W czasie zadania mieści się konstrukcja metody i usług, źródła, tworzenie i zapis
checkpointów, przygotowanie żądań, początkowe błędne propozycje reuse, operacyjne audyty,
diagnoza Delta, wybór/przeprowadzenie prób, filtrowanie i kompilacja H, walidacja,
aktualizacja rejestru, późniejsze żądania i trwały zapis. Nie ładuje się darmowo
FINAL_CLASSES z R060C/R061A. Liczone są wall-clock, CPU całego procesu (wraz z usługami
w wątkach), peak RSS i fizyczne HTTP/bajty. Czas procesu od uruchomienia do zakończenia
oraz końcowe eksporty i odrębny audyt są raportowane osobno. Czas zadania nie obejmuje
końcowego zatrzymywania serwerów. Surowe logi i wewnętrzne zdarzenia kontrolera są
instrumentacją WLICZONĄ w pomiar; nie odejmujemy jej szacunkowo po zobaczeniu wyniku.
To koszt tej instrumentowanej implementacji, nie dolna granica kosztu samej idei P1.

## Oddzielenie eksperymentu od laboratorium
Historyczne run_probe wykonywało dodatkowy pełny replay po każdej właściwej próbie.
W R062A ten replay nie jest częścią mierzonego P1. Cała poprawność jest kontrolowana
później na dowodach przez audytor. W ramieniu FULL pełny replay jest WŁAŚCIWĄ próbą,
a nie dodatkiem. Nie ma też sztucznego żądania wprowadzanego wyłącznie po to, aby
zademonstrować PENDING: bariera i prawdziwa walidacja pozostają.
Są to jawne nowe metody run_probe/stage_validate w RUNTIME_R062A.py, nie retusz historii.
Adapter completed bierze współrzędne dwóch nowych źródeł z protokołu; są to prawdziwe,
płatne wykonania. Patrz DRAFT_QA_NOTE.md. Rdzeń R060C i język pozostają bajtowo zachowane.

## Jakość i wynik
Pierwsza propozycja reuse jest zachowana nawet wtedy, gdy jest błędna. Jeżeli
zaplanowany audyt ją skoryguje, odbiorca dostaje referencję dopiero po wykonaniu audytu;
jego koszt i koszt wywołanej naprawy są w opóźnieniu tego żądania. Początkowe klasy P1
mają audyt 100%; po ich naprawie obowiązuje z góry zadany audyt 20% i pierwszych 8 żądań.
Nie jest to gwarancja zerowego błędu na dowolnych nowych danych. Niewykryty operacyjnie
błąd zostaje znaleziony przez późniejszą referencję i blokuje porównanie korzyści metody.
Czasu tej odrębnej referencji nie wliczamy selektywnie jednemu ramieniu i nie korzysta z
niej uczenie. Referencja sprawdza WSZYSTKIE wydane i pierwotne odpowiedzi.

Kandydat przewagi wymaga zero błędów wydanych, udokumentowanych pełnych cykli oraz
co najmniej 10% mniejszego czasu całego zadania od wszystkich kwalifikujących się
baseline'ów w obu instancjach. Osobno raportowane są grupy label-only i white-box.
Dwa przykłady i jeden przebieg NIE ustanawiają istotności statystycznej ani korzyści
we wszystkich zastosowaniach. Brak przewagi w horyzoncie 192 żądań jest zachowywany;
nie przedłużamy próby aż do pierwszego korzystnego punktu. Cumulative wyniki 32/64/128/192
są etapami TEGO SAMEGO strumienia, nie niezależnymi powtórzeniami.

## Bezpieczeństwo i wykonanie
Tylko iMac, Python >=3.10, biblioteka standardowa, 4 usługi 127.0.0.1, brak nowych
zależności/SSH/Grid2Op. Maksymalnie 15 minut runnera, 5 minut audytora, 110 s na ramię,
1600 HTTP na ramię. Zatrzymywane są tylko procesy utworzone dla tego nowego uruchomienia.
Wyniki częściowe są archiwizowane z NEEDS_REVIEW_PARTIAL. Wszystkie stare katalogi zostają.
Miejsce na surowe dowody jest ograniczone do 1.2 GB; wynik ZIP jest kompresowany.
Nie powtarzać po błędzie bez oceny. Finder zaznacza nowy ZIP w do_odeslania.

Status PASS_AUDIT_COLD_FULL_CYCLE_COST_PILOT znaczy poprawne wykonanie/audyt,
NIE automatyczną przewagę P1. Wnioski NO_NET_GAIN lub NOT_ELIGIBLE są pełnoprawne.

## Źródła zasad technicznych (odczyt 20.10.2026)
https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.flow.dinitz.html
https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.flow.minimum_cut.html
https://docs.python.org/3/library/time.html
Definicje algorytmów i zegarów pochodzą z tych dokumentacji; projekt workloadu,
protokołu, własny kod i wynik P1 nie są twierdzeniami tych źródeł o P1.
