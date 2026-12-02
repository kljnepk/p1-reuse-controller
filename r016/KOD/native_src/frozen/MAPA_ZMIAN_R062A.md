# Zmiany względem wersji referencyjnej

Zachowane pliki i hashe: FROZEN_CODE.json. Nie są importowane wyniki historyczne.
RUNTIME.Controller dziedziczy handle, route, diagnose, update_family, validate oraz
bootstrap bez zmiany tożsamości funkcji. Podmienia run_probe (kontrola wyboru
CHECKPOINT/FULL; brak drugiego laboratoryjnego replay), stage_validate (ten sam
zapis PENDING/walidacja, bez sztucznego zapytania testowego) oraz completed
(współrzędne płatnych źródeł z nowego protokołu, nie gotowy wynik).
Adapter FlowAdapter i materialize pozostają zachowane. Configuration memoizuje
hash statycznego kontekstu raz przy zimnym starcie, jednakowo dla wszystkich metod.
Services.origin zastępuje mały macierzowy solver nowym Dinitzem na listach sąsiedztwa.
Nie przekazuje rozwiązania uczącemu P1; certyfikat jest odrębnym, jawnie mocniejszym
interfejsem metody PREPARED_CERT_CACHE. Warianty LAN R056A nie są automatycznie częścią
tego lokalnego badania. Rodzina H (33768) i wybór dodatkowych prób są niezmienione.
Audytor AUDIT_CORE jest jawną adaptacją odrębnego audytora R060C; AUDYT_R062A dodatkowo
sprawdza wszystkie metody, jakość wydanych odpowiedzi, referencje i rachunek czasu.

Nowy kontrakt jakości rozdziela propozycję od dostarczenia. Nie twierdzi, że
początkowe błędne reuse nie wystąpiło. Po audycie referencja jest wydawana przed
uznaniem żądania za zakończone; opóźnienie obejmuje wykonany audyt i naprawę.
