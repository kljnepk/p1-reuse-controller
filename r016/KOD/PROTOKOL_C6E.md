# P1 C6E — prerejestracja testu integracyjnego

## Hipoteza

Mechanizmy przyczynowej diagnostyki, lokalnej naprawy warunku i kontrolowanej emisji P1 mogą ujawnić i naprawić brakującą relację pomiędzy **dwoma prawdziwymi** procesami obliczeniowymi. Każdy origin samodzielnie daje poprawne decyzje, ale ich naiwna koniunkcja nie wystarcza do kwalifikacji wspólnej operacji.

## Świadectwo rozstrzygające

1. W tym samym kernelu C6D uruchamiamy na świeżo fizyczny graf i SQL.
2. Fizyczny join E1: obie składowe ALLOW, wspólny wynik ALLOW; alternatywny punkt o różnicy 22 daje DENY.
3. Publikujemy dwie zgodne H, a nie gotową jedyną odpowiedź.
4. Przed fizycznym E2 tworzymy i zapisujemy błędne diagnostyczne Y1. Potem fizyczne E2: składowe nadal ALLOW, ale łącznie DENY przy różnicy 24.
5. Dwie H tracą jednomyślność przy E2; płatny E2 pozostawia jedną relację.
6. Rodzina 1 jest atomowo wyłączana, a niedostarczone stare pozwolenie anulowane.
7. Nowa certyfikacja obejmuje dwie dziedziczone certyfikacje rodziców, świeżą rewizję oraz matematyczne sprawdzenie wszystkich punktów obszaru.
8. Dwa nowe JOINT są trwale dostarczone przed ich fizyczną kontrolą.
9. Wycofanie uprawnienia SQL anuluje oczekujący skutek JOINT bez naruszenia uprawnienia GRAPH w chwili kaskady.
10. Po zakończeniu całego testu standardowe zamknięcie wyłącza wszystkie epoki i certyfikaty, dlatego końcowy stan GRAPH=OFF nie oznacza porażki izolacji w momencie kaskady.

## Kontrole zewnętrzne

Niezależny moduł audytora nie importuje kernela, adaptera ani join workera. Odtwarza 19 grafowych oraz 18 SQL obliczeń, 5 fizycznych join, weryfikuje epoki i HMAC, wylicza maksymalny przepływ Edmondsa–Karpa, kontroluje 96 punktów w 3 obszarach certyfikacji oraz pełną chronologię emisji. Następnie wymagamy 26/26 odrzuconych rzeczywistych manipulacji, z czego 8 z ponownie obliczonymi powiązaniami.

## Porównanie

Dla 64 par w dwóch rozłącznych obszarach: bez ręcznej reguły JOIN (tylko AND składowych), z prawdziwą regułą JOIN kodowaną ręcznie oraz z naprawioną H P1. Odmienna ilość informacji w baseline'ach jest jawnie dokumentowana. Nie jest to niezależna ocena SOTA.

## Falsyfikacja

Przyjęcie złego wyniku JOINT, nieuprawniona emisja po kaskadzie, zmiana niepowiązanego GRAPH w chwili kaskady, brak fizycznego E2, poprawnie wyglądający lecz semantycznie fałszywy łańcuch świadectw lub choć jedna nieodrzucona mutacja oznacza STOP.

## Kontynuacja

C6F: automatyczna propozycja *struktur* powiązań między domenami (nie tylko progu w ręcznie zadanej różnicy), żywy wyścig parent-revoke vs child-issue, dalej testy na realnym, nie tylko syntetycznym workflow. Warianty te nie są wykazane przez C6E.
