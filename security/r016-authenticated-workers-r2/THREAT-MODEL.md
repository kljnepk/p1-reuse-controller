# Granica zaufania i dostęp do kluczy

R2 sprawdza uwierzytelnienie żądań do lokalnych usług R014. Testy odrzuciły nieuwierzytelnione żądania TCP oraz fałszywy MAC dispatchu bez zapisu origin, effect lub wire. To nie jest izolacja procesu ani ochrona przed procesem, który może odczytać klucze.

## Skąd pochodzą poświadczenia

- `r016/CI_GIT/run_ci.py:107-132` tworzy katalog `PRIVATE` z trybem `0700`, generuje klucze HMAC kontrolera oraz klucz dispatchu, zapisuje `controller-auth.json` z trybem `0600` i tworzy pliki konfiguracji ról.
- `r016/KOD/RUNTIME_C71.py:23-40` wczytuje materiał z pliku autoryzacji lub pamięci procesu, tworzy nonce i MAC żądania; dla `/commit` tworzy osobny MAC dispatchu.
- `r016/KOD/SERVICE_R014.py:60-71` sprawdza MAC, nonce i dla commit MAC dispatchu przed przyjęciem operacji. Serwer wiąże się z `127.0.0.1` w `:193-199`.
- `r016/KOD/LOCAL_ENGINE_R014.py:74-86` dodaje hook audytowy Pythona ograniczający odczyty z `PRIVATE` wewnątrz danego procesu. Nie jest to sandbox systemu operacyjnego i nie ogranicza innych procesów.

## Co chroni R2, a czego nie

R2 ogranicza klienta lokalnego TCP, który nie ma kluczy i próbuje podszyć się pod kontroler. Nie blokuje procesu działającego pod tym samym kontem użytkownika, jeśli ten może odczytać pliki `PRIVATE` albo uzyskać materiał kluczowy z pamięci procesu. Tryby `0700/0600` ograniczają dostęp innych kont, lecz nie stanowią izolacji między procesami tego samego właściciela. MAC-y są symetryczne; dostęp do klucza pozwala generować poprawne podpisy.

Nie wykazano ochrony po przejęciu hosta/konta, wykradzeniu kluczy, dostępie debuggera do procesu ani ruchu poza modelem lokalnego loopback. Wdrożenie wymagające takiej ochrony potrzebowałoby odrębnej granicy systemowej dla kluczy i procesu kontrolera. Nie należy opisywać R2 jako ochrony przed lokalnym procesem z dostępem do kluczy.
