# P1 C6D R001 — prerejestracja i odbiór

## Hipoteza testowa
Rzeczywiście **ten sam, domenowo neutralny kernel** może wykonywać sterowanie rodzinami H, rewizjami, świadectwami i skutkami odbiorcy dla dwóch odmiennych, świeżo obliczających origin: natywnego grafowego R062A i transakcyjnego SQL.

## Warunki PASS
1. Parent C6C native ZIP ma poprawny SHA-256, niezmieniony manifest 347/347 i brak niebezpiecznych ścieżek; 206 dotychczasowych plików kodu zachowanych bajtowo.
2. Dwa fizyczne lokalne origin: grafowy (normalize/context/prepare/opaque_origin) i SQL (normalize/prepare/origin), wraz z rzeczywistymi wznowieniami CP2 i CP3; SQL CP2 wykonuje tylko prepare→origin na lokalnie wyliczonym deterministycznym podpisie normalizacji.
3. Jeden `KERNEL_C6D.py`, jedna baza i łańcuch zdarzeń; dla obu domen prawdziwe E1/E2, fizycznie skonsumowany błędny wynik w izolowanym odbiorniku przed E2, wielohipotezowa rodzina 2→1, odrębne certyfikaty ALLOW/DENY i co najmniej dwa wyniki dostarczone przed kontrolą paid origin.
4. Wspólny kernel odmawia starego certyfikatu, wyłącza oczekujące wydanie oraz utrzymuje izolację domen. Wszystkie świadectwa zawierają domene, epokę, source_sha, rewizję, H_SHA i fizyczny anchor.
5. Niezależny audyt bez importu kodu kernela, adapterów i RUN rekonstruuje 27 origin, wyniki domen, 66 zdarzeń, dowody zakresowe, kolejność issue→ACK→post, stan rodzin. Wszystkie 25 zaplanowanych manipulacji muszą zostać odrzucone, w tym sześć po spójnym przeliczeniu wybranych hashy i danych.
6. Instalator append-only, prawidłowy STOP przy błędzie, manifest wynikowy z pełnymi SHA-256 oraz `open -R` dla dokładnego ZIP-a na macOS.

## Odróżnienia dowodowe
- Real physical origin != późniejsze niezależne przeliczenie.
- H consensus != uprawnienie do wydania; w obu domenach wymagamy oddzielnego, warunkowego dowodu matematycznego.
- Jeden wspólny kernel dla dwóch domen != ogólna gwarancja dla każdego obcego systemu.
- Audyt offline i testy negatywne != formalne wyczerpanie wszystkich harmonogramów współbieżności.
- Cztery dodatnie wykonania != przewaga nad stanem nauki. To sprawdzimy na kolejnych złożonych zadaniach, nie redukując sukcesu do kosztu/cache.
