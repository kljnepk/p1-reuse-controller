# C6V — wiele hipotez w tej samej kolejce

C6U przyjęty z natywnego wyniku iMaca: SHA256 72f8a8bfe8aea3b0c33c677d795d1f8cdfd8f4d16f32d573507d8023ccc6d003, manifest 551/551, 402 pliki kodu. Powtórzono sześć audytów i zestawów testów; raporty identyczne. Potwierdzenie: PARENT_ACCEPTANCE_C6U.json.

C6V dodaje dwa utrwalane tryby tego samego kontrolera. ACTIVE próbuje rozstrzygnąć pozostałą niepewność dodatkowymi wznowieniami. CONSENSUS pozostawia wiele hipotez i pozwala użyć konkretnego zapamiętanego wyniku wyłącznie tam, gdzie wszystkie hipotezy zgadzają się z nim, a żądanie spełnia G1 i certyfikowany zakres.

W scenariuszu CONSENSUS kontroler najpierw naprawdę wykorzystuje dwa różne wyniki potomne, następnie przygotowuje dwie kolejne operacje. Przychodzi żądanie, na którym hipotezy się różnią. Rzeczywiste wykonanie węzła rozstrzyga ten przypadek. Kontroler zapisuje odpowiedź, odwołuje stare certyfikaty, anuluje dwie nigdy niewysłane operacje, waliduje ocalałą hipotezę i publikuje nową rewizję. Dwie następne operacje korzystają już z tej rewizji. Kontrakt nie zmienia się w całym scenariuszu; E1 pozostaje oryginalne.

Kontrolowane przerwania obejmują oczekiwanie przed zapytaniem, odpowiedź utrwaloną przed zmianą H, atomową zmianę H i efekt zdalny przed lokalnym ACK. Dwa pierwsze nie powodują ponownego fizycznego zapytania już zapisanego wyniku. Ostatni kończy się uzgodnieniem tego samego skutku. To cztery konkretne granice odzyskiwania, a nie deklaracja odporności po dowolnej instrukcji.

Osobny scenariusz ACTIVE przechodzi przez ten sam CONTROLLER_C6V.py i odtwarza pełny cykl C6U: późne sprzeczności, dwa anulowania, zmianę rewizji i pusty H. Łącznie dwa scenariusze, osiem SIGKILL, cztery anulowane pending i osiem skutków potomnych. Nie przedstawiamy tych dwóch przebiegów jako jednego.

Po lokalnej kwalifikacji potrzebny jest natywny wynik C6V z iMaca. Instalator jest jednym plikiem z osadzonym wydaniem; nie wymaga osobnego ZIP-a. Zachowuje wszystkie 402 pliki poprzednika i tworzy nowy katalog. Wymaga poprzedniego oryginalnego wyniku C6U w ~/implementacja_p1/do_odeslania. Nie nadpisuje istniejącego etapu. Wynik i błędy są pakowane do ZIP; skrypt prosi Finder o pokazanie pliku.

Droga do pełnego P1 jest opisana punkt po punkcie w CLAIM_MATRIX_C6V.json i GAP_REGISTER_C6V.json. Do kwalifikacji w aktualnej wersji pozostają warianty checkpointów i kontekstu, dokładny wariant trzech współrzędnych oraz połączona ścieżka wielu H do pustego H. Potem odbiór całości. Nie ma podstaw do podawania procentu ukończenia na podstawie liczby testów.
