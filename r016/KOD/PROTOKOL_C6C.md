# C6C — protokół eksperymentu i warunki zaliczenia

## Zamrożona baza
C6B natywny wynik o SHA-256 `a29f945862de432327450e0051e6f19de9f9dd150fd58210d3ee619dcb3dd807`: 318 plików manifestu, CP1–3, rodzina H CAS, trwałe dostarczenia, 26 negatywów, audyt PASS. Bazę zachować **bez zmian**, nie ponawiać serwisu grafowego.

## Hipoteza C6C
Czy mechanizm przyczynowy P1 — E1/E2/Δ, fizyczne wznowienia, aktywna eliminacja H, naprawa rodziny, certyfikowany wynik i odwołanie uprawnienia — wykonuje się też na **innym typie obliczeń**, np. transakcyjnej kwalifikacji zamówień w SQLite?

## Rejestr dowodowy
1. Nowy fizyczny serwer loopback HTTP i oddzielna SQLite z rzeczywistym SQL.
2. E1: `ALLOW`, E2: `DENY` dla tego samego historycznego podpisu; błędne Y1 konsumowane w diagnostyce **przed** prawdziwym E2.
3. CP2 wykonuje prepare→origin po zmianie `locked`; CP3 wykonuje tylko origin po zmianie `requested`.
4. Adaptacyjne próby tworzą rodzinę 2 hipotez, potem fizyczny spór prowadzi do jednej H; rewizja wymienia certyfikaty i anuluje niedostarczone wydanie.
5. Dwie odpowiedzi, jedna ALLOW i jedna DENY, są wydane przed identycznym semantycznie origin. Certyfikacja wymaga odrębnego kontraktu monotonicznego dla **faktycznie przypiętej** usługi SQL.
6. Audytor bez importu RUN/CORE przelicza SQL, MAC sesji, kolejność etapów, historię H, wszystkie punkty w certyfikowanych przedziałach, odbiorcę oraz chronologię ACK→kontrola.
7. 23 kontrolowane fałszerstwa. Brak choć jednego odrzuconego testu = STOP, nie PASS.

## Negatywne interpretacje
To **nie** jest atestacja obcego serwera, dowód dowolnego black boxa, certyfikat prawny ani dowód ekonomiki czy wyjątkowej przewagi funkcjonalnej. Kwalifikacja transferu do SQL jest pierwszym krokiem przed wspólnym produkcyjnym kernelem.
