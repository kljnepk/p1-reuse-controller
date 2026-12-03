# P1 C6M — protokół odbioru i granice

**ID:** P1_R070C6O_C6M_DURABLE_LANGUAGE_RECOVERY_R001_20261107.

## Pytanie

Czy ta sama trwała maszyna P1, która diagnozuje i naprawia klasy, potrafi zachować obalenie swojego starego języka, samodzielnie utworzyć dodatkową skończoną rodzinę z nowym polem, odzyskać rzeczywiste Ychild oraz poprawnie odmówić reuse, kiedy również rozszerzenie zostanie wyczerpane?

## Warunki odbioru

1. Zachować 298 plików rodzicielskich C6L bajtowo, źródłowe AS_FILED oraz całą historię na iMacu. Nowe wykonanie używa świeżych usług i świeżej bazy, nie zmienia natywnego C6L.
2. W jednym przebiegu kontroler sam prowadzi cztery kolejne diagnozy: trzy zakończone naprawą, czwarta zakończona prawidłowym OFF z pustym H. Program badawczy nie wybiera za kontroler hipotezy, maski interwencji ani następnego kroku naprawy.
3. Trzeci cykl powstaje po rzeczywistym paid postcheck wcześniej poprawnego ACK, a nie po poleceniu administratora „napraw”. Musi zachować stary ACK, referencję i niezgodny wynik.
4. Stare H rzeczywiście puste. Dodatkowy język budować z pól ujawnionych w źródłowych zależnościach i delta, a jego progi z fizycznych obserwacji. W tym eksperymencie dopuszczone są wyrażenia liniowe do trzech pól, współczynniki ±1, nierówności <= lub >=. To jawny ograniczony słownik operatorów.
5. Płatne walidacje muszą nastąpić przed publikacją i certyfikacją naprawy. Świadectwo klasy zachowuje G1, źródłowy Ychild, epokę, rewizję i prawdziwy punkt źródłowy, również gdy źródło leży na granicy zakresu.
6. Dwa nowe rzeczywiste, nieidentyczne semantycznie wydania Ychild po rozszerzeniu. Origin nie może być wywołany w ich oknie wydania; późniejsze kontrole są oddzielne i fizyczne.
7. Przypadek nieopisywalny zadanym językiem ma pozostawić H puste i uprawnienia OFF, bez zastępczego „prawdziwego modelu” wstrzykniętego do generatora. Dwa kolejne żądania wymagają paid fallback. GRAPH i SQL pozostają nietknięte i aktywne do zakończenia badania.
8. Przerwać rzeczywisty kontroler w czterech punktach: po trwałej sondzie, po zdalnym skutku przed ACK, po ACK przed postcheck oraz po trwałym zapisaniu nowego języka. Wznowienie nie może usuwać dowodów, dublować skutku ani ponownie opłacać już trwale zapisanej sondy.
9. Audytor bez importu kontrolera, języka, runtime i nowej usługi ma odtworzyć decyzje z surowych śladów: graf przez Dinica, SQL i JOIN poprzez podpisane odpowiedzi i semantykę kontraktu. Nowe H rekonstruuje innym algorytmem przedziałów dopuszczalnych progów.
10. Wszystkie 40 zaplanowanych manipulacji muszą zostać odrzucone, w tym 9 ze spójnie przeliczonymi wybranymi danymi. Błąd wykonania samej mutacji nie jest zaliczeniem.

## Wymagane metryki lokalnego przebiegu

Oczekiwane dla zadanych wejść: GRAPH 76, SQL 81, JOIN 73 fizyczne obliczenia; podzbiory delta [15,1,3,7]; H trzeciego cyklu 3→2→1, czwartego 10→6→3→1→0; 7 trwałych skutków łącznie, 6 zgodnych paid postcheck i 1 późniejsza niezgodność uruchamiająca naprawę; 2 nowe reuse po odzyskaniu języka; 2 paid fallback po końcowym OFF; 4 SIGKILL i 12 startów kontrolera. Liczby opisują ten konkretny protokół, nie ogólny limit zdolności.

## Kontekst dowodowy rodzica

Log iMaca deklaruje C6L PASS (SHA c198f3e351e517dc1bcaae52e8491d2eb0c42d9a1ab6c5cec9dfc9f991635fcd). Bajty tego pliku nie były dostępne w środowisku przygotowania C6M. Odtworzono i ponownie wykonano oryginalny instalator C6L, korzystając ze zweryfikowanego natywnego C6K i oryginalnego wydania C6L. Odtworzone źródła są te same; wynikowe sesje i SHA nie są tym samym dowodem co sesja użytkownika.

## Nieobjęte zakresem

Prywatny heldout, ranking SOTA, pełna dowolna synteza operatorów, restart wszystkich usług/OS, model złośliwego hosta, wielohostowe commit, pełna przestrzeń kontekstów i wersji. Brak twierdzenia o kompletnej realizacji zastrzeżeń 1–15. Skończona rodzina H jest zgodna z oryginalnym założeniem patentowym; automatyczne rozszerzanie jej języka to dodatkowa zdolność, nie nieskończenie odsuwany warunek ukończenia P1.
