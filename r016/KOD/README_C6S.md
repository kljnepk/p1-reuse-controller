# P1 C6S — legalny checkpoint i bezpieczne zatrzymanie

C6R z iMaca został odebrany: SHA 65ff251b913b68dd5a8d052a1b8b9c3c9de664822ad9b3eb915970f2db651b4f, manifest 452/452, 365 plików kodu. Lokalnie ponowiony audyt, bramki 12/12 i falsyfikacje 57/57 przeszły. C6S dodaje 12 plików; żaden plik przodka nie jest zmieniany.

C6S wykonuje pięć oddzielnych scenariuszy z fizycznymi usługami GRAPH/SQL/JOIN. Poprawny najpóźniejszy checkpoint CP3 jest wybierany; niezgodna wersja CP3 powoduje CP2; niezgodny kontekst CP3 i wersja CP2 powodują CP1; niespójność request/opaque_payload w CP3 powoduje CP2; wszystkie niezgodne konteksty powodują zatrzymanie naprawy i fizyczne obliczanie kolejnych żądań.

Oryginalne E1, ich identyfikatory, stany, potwierdzenia i pieczęcie pozostają niezmienione. Kontrolowane błędy dotyczą osobnego trwałego magazynu odczytywanych kopii. Hashe tych błędnych kopii są przeliczane, więc samo sprawdzenie SHA nie wystarcza. Kontroler nie dostaje nazwy scenariusza ani oczekiwanego checkpointu. Używa metadanych bieżącego adaptera i oryginalnej pieczęci źródła. Wznowienie wykonuje fizyczny pozostały odcinek przepływu, bez ponownego normalize. SQL zachowuje wcześniejszą ścieżkę CP2/CP3.

Zakres: zgodność i pochodzenie zapisanych checkpointów w ograniczonym profilu. Nie wykazano migracji rzeczywiście zaktualizowanej usługi ani zmiany jej kontraktu w trakcie działania. Nie jest to pełne P1 ani dowód przewagi nad metodami zewnętrznymi.

## Uruchomienie na iMacu

Pobierz ZIP wydania i plik P1_C6S_CHECKPOINT_START_R001_20261111.sh do Downloads. Nie rozpakowuj ZIP. Uruchom polecenie podane w rozmowie. Wymagany jest oryginalny wynik C6R w ~/implementacja_p1/do_odeslania i dotychczasowy Python >=3.10: ~/Downloads/P1_GRID2OP_R016.108a_0ig/venv/bin/python. Instalator weryfikuje wszystkie źródła, tworzy nowy katalog C6S, wykonuje scenariusze i audyt oraz ujawnia ZIP wyniku w Finderze. Katalogu poprzednika nie nadpisuje. Powtórzenie tej samej instalacji zatrzyma się, jeśli katalog C6S już istnieje.

## Kolejność dalszych prac

1. C6R: oryginalny E1 i zwykłe identyfikatory — odebrane na iMacu.
2. C6S: wybór legalnego zapisu, podwójna reprezentacja i brak legalnego zapisu — przygotowane; odbiór iMaca wymaga nowego wyniku.
3. Aktywne pytanie rozróżniające hipotezy wykonane przez checkpoint; wspólny przebieg dla relacji trzech współrzędnych.
4. Cykl życia H: rzeczywiste pending przy unieważnieniu, pusty H, późna sprzeczność.
5. Odbiór uzgodnionego profilu odniesienia według macierzy wymagań. Lista nie oznacza pięciu pozostałych paczek ani procentowej kompletności pełnego P1.
