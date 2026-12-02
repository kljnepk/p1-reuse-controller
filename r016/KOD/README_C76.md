# C76 — zweryfikowany wynik i historia efektów

Rodzic: natywny C75 z iMaca, pełny STOP_PELNE.zip, SHA-256 dab8246b900702729b9b0a72a542469ed0a14f42d72d6e36c9eaa0c4b71b3de5. Manifest 4518 pozycji, 553 pliki kodu i zasobów. Wszystkie pozostają niezmienione.

## Przyczyna i zakres poprawki
C75 ukończył 60 wariantów. Pełny P1 C74 miał 286/288 zgodnych etykiet historycznych, 12 błędnych początkowych efektów i dwa błędne późniejsze efekty. Mechanizm wykrył późne kontrprzykłady, ale z założenia zachował historyczny ACK. C76 nie przepisuje tego ACK ani efektu.

C76 dodaje trwały wynik dla każdego zakończonego żądania. Zawiera status, ok, verified_label z istniejącego pomiaru fizycznego, historyczny wynik, wszystkie efekty tego żądania i ich własne kontrole. EFFECT_CONTRADICTED i ok=false oznacza co najmniej jeden wykonany efekt sprzeczny z kontrolą. Uwzględniane są również początkowe skutki Y1, nawet gdy późniejszy fallback zwrócił poprawną etykietę. EFFECT_CONFIRMED oznacza zgodność wykonanych efektów z ich kontrolami. PHYSICAL_RESULT oznacza pełny pomiar bez efektu tego żądania.

Zweryfikowana etykieta dotyczy oznaczonego pomiaru i generacji usługi. Nie jest bezterminowym uprawnieniem do reuse. Nie ma automatycznej kompensacji, cofnięcia skutku ani twierdzenia, że błędom zapobieżono. C75 pozostaje niezaliczony według swojego pierwotnego kryterium; C76 sprawdza jawny kontrakt rozliczenia wyniku.

## Trwałość i odtwarzanie
Wynik wraz ze zdarzeniem publikacji powstaje w jednej transakcji SQLite. Aktualizacja i usunięcie wyniku są blokowane. Restart sprawdza powiązanie z historią i dowodami oraz nie publikuje wyniku drugi raz. Przed kontrolą po efekcie nie istnieje końcowy wynik. Klient otrzymuje C76_RESULT dopiero po utrwaleniu i walidacji; ok=false pozostaje jawnym niepowodzeniem żądania, mimo ukończenia pracy procesu.

## Próba C76
- 12 pełnych uruchomień P1, 288 żądań, te same trzy ziarna C75. To regresja na znanych kontrprzykładach, nie nowy heldout.
- Porównanie wszystkich fizycznych wywołań, hipotez, certyfikatów, historycznych odpowiedzi i efektów z natywnym C74 z C75.
- Osobny audyt wyników na podstawie fizycznych rejestrów usług, konsumenta i jawnej reguły wyłącznie po wykonaniu. Uczący się kontroler nadal nie odczytuje prywatnej reguły.
- Dwa scenariusze cyklu życia, 22 rzeczywiste SIGKILL, w tym sześć nowych przerwań przed/po utrwaleniu wyników. Dodatkowo cztery SIGKILL w scenariuszu zmiany generacji w czasie walidacji.
- 8 testów na rzeczywistych zatrzymanych bazach, w tym atomowy rollback i zakaz wyniku przed postcheckiem. 16 falsyfikacji, w tym 10 z ponownie policzonymi hashami i zsynchronizowanym wyjściem klienta.

PASS oznacza poprawność nowego kontraktu, zachowanie historii i przejście regresji. Nie oznacza 288 poprawnych skutków. Na znanych wejściach oczekuje się 274 żądań bez wykrytego błędu efektu i 14 jawnych niepowodzeń (12 początkowych, 2 późne). Fizyczny koszt pozostaje 1296 TARGET i 4595 HTTP. Nie ma nowej przewagi kosztowej ani testu rzeczywistego zastosowania.

## Uruchomienie i pliki
Pobierz P1_C76_JEDEN_PLIK_R001_20261116.sh. Starter używa fizycznej ścieżki katalogu tymczasowego macOS i zachowuje blokady dowiązań. Wymaga rodzica C75_STOP_PELNE.zip w ~/implementacja_p1/do_odeslania. Tworzy nowy katalog etapu C76. Po zakończeniu wskazuje wynikowy ZIP lub pełny STOP_PELNE.zip w Finderze. Pakowanie obejmuje wszystkie dowody, również bazy większe niż 50 MB.

Dalsza praca: rzeczywiste zapobieganie błędnym skutkom lub jawnie określona kompensacja oraz ograniczenie kosztu monitorowania. Zmiana samej etykiety historycznej nie jest rozwiązaniem tych problemów.
