# R064A: zakres zmiany a P1

Jest to mapa techniczna, nie opinia prawna. Podstawa: referencyjny kod R060C,
operacyjne warstwy R062A oraz natywne ślady R063A. Nie tworzymy arbitralnego
procentu "zachowanego P1".

| Zakres | Decyzja w R064A |
|---|---|
| E1, Y1, trace, legalny odtwarzalny stan i powiązanie ze źródłem | Bez zmian; wszystkie checkpointy i wykonania porównane w DB |
| Błędne reuse E2, kontekstowa referencja | Bez zmian; każda pierwotna i wydana odpowiedź zachowana |
| Delta, podzbiory, rzeczywiste próby z E1 | Bez zmian; payloady, odpowiedzi i zdarzenia sprawdzane |
| Wybór prób, filtrowanie H, nowa relacja | Bez zmian; język i funkcje niezmienione |
| Wspólny rejestr, PENDING, rzeczywista walidacja, lokalne zmiany | Bez zmian; te same transakcje i wszystkie zapisy |
| Późniejsze kierowanie, wersje, zakresy, audyty, odmowy | Bez zmian logicznych; optymalizujemy tylko odczyt napisu state używany do wyboru audytu początkowego |
| Wariant wielu H i puste/zmieniane H | Kod pozostaje; ten pomiar wybiera P1_SINGLE z ALLOW unanimous, nie powtarza całego BQC benchmarku |
| System/program/nośnik | Nowa warstwa kodu i dotychczasowy program zapisane w odrębnym katalogu; dotychczasowy tryb lokalnych usług |
| Oddzielne rozszerzenia LAN | Nie są automatycznie częścią tego wyniku |

W R064A nie ma zmiany checkpoint policy, sztucznego zwalniania origin, usunięcia
walidacji, podania gotowej hipotezy, darmowego wczytania wyuczonych klas ani
zmiany modelu H. Cache state nie jest cache odpowiedzi obliczeniowych: wspomaga
odczyt sterującego metadanymi napisu z aktualnie widocznego wiersza SQLite.

Ta konkretna poprawka ma status ZWYKŁA_OPTYMALIZACJA_IMPLEMENTACJI, a nie
POTWIERDZONA_NOWOŚĆ. Architektoniczny kierunek wcześniejszego wykonywania
wyuczonego predykatu pozostaje osobną propozycją i nie jest wdrażany w tej paczce.
