# P1 C6X — trzy współrzędne, ciągły CONSENSUS, kontekst cache

C6W przyjęty po ponownym audycie: natywny Darwin, 770 wpisów manifestu, 428 źródeł. C6X dodaje pliki, bez zmiany tych źródeł.

## Uruchomienie na iMacu

Pobierz P1_C6X_JEDEN_PLIK_R001_20261113.sh do Downloads. Użyj polecenia SHA z wiadomości. Skrypt zawiera pełną nową paczkę i nie wymaga osobnego ZIP wydania. Korzysta z przypiętego wyniku C6W w ~/implementacja_p1/do_odeslania oraz istniejącego Pythona P1. Nie nadpisuje istniejącego etapu ani wyniku.

Wynik: ~/implementacja_p1/do_odeslania/P1_R070C6Z_C6X_LINEAR_CONSENSUS_CONTEXT_R001_20261113_WYNIKI.zip. Finder otrzymuje polecenie pokazania pliku. Po powodzeniu odeślij ZIP i końcówkę logu. Przy STOP odeślij utworzony ZIP STOP i log; nie kasuj dowodów.

## Co się zmienia

1. Predykat credit + locked >= 2*stock działa w aktualnym kontrolerze, kolejce i fizycznym odbiorcy.
2. CONSENSUS przechodzi w jednej bazie od dwóch hipotez przez późną sprzeczność, kolejną rewizję i wyczerpanie zadeklarowanego języka do trwałego OFF oraz wykonania fizycznego.
3. Zgodna odpowiedź kontrolna nie przedłuża certyfikatu poza jego kontekst. Zmiana generacji przy takim samym ALLOW atomowo odwołuje certyfikaty, anuluje niewysłany INTENT i kieruje żądania do usługi; ich rzeczywiste wyniki to DENY.

Osiem scenariuszy regresji C6W oraz trzy powyższe wykonuje ten sam CONTROLLER_C6X.py. Łącznie 18 rzeczywistych SIGKILL. Kontroler zachowuje oryginalne E1; test steruje wejściami, zewnętrznym kontraktem i procesami, nie wywołuje naprawy ani nie dostarcza wybranego modelu.

Status końcowy pozostaje NOT_FULL_P1 do natywnego odbioru C6X i zamknięcia macierzy wymagań. Ograniczenia profilu: jeden host, prywatny znany certyfikator, skończony język, usługi pozostają uruchomione. To nie są automatycznie dodatkowe wymagania P1 ani deklaracja przewagi SOTA.
