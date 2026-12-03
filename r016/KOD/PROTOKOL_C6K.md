# P1 C6K — prerejestracja warunków odbioru R001

**Punkt wyjścia:** natywny `P1_R070C6L_C6J_BLIND_JOIN_DRIFT_GUARD_R001_20261105_WYNIKI.zip`; SHA-256 `c1a0d4b1b48b5e8623e8e0608606cb3cf68dae83fac3288ebd0d0f3e9040017c`, 308 plików manifestu i 274 bajtowo przypięte pliki kodu. Stary eksperyment zachować; nowa gałąź append-only.

1. Uruchomić trzy świeże fizyczne serwisy graf/SQL/JOIN. Utrzymać certyfikaty GRAPH/SQL, nie wynosić prawdziwej polityki JOIN do generatora H.
2. Faza 0: old_h z kolizji podpisu; rodzina H, certyfikat starego Ychild, poprawny fizyczny monitor, poprawny trwały commit i niezależny origin po ACK.
3. Pierwszy podpisany canary `ALLOW`; osobny administrator przełącza JOIN przed commit; receiver odrzuca dawną dzierżawę bez skutku. Dopiero następny fizyczny canary `DENY` informuje Guard o sprzeczności. Odwołuje tylko JOIN.
4. Repair1: nowa kompozycja operatorów 4→2→1 z fizycznych E1/E2, sondy i wykorzystanego (niepowtórzonego) canary; nowa rodzina i dowody, nowe trwałe Ychild oraz fizyczny postcheck.
5. Drugi podpisany canary `ALLOW`; zewnętrzny admin przełącza policy `>=28` na `>=29` **między** pomiarem i commit. Druga fizyczna odmowa bez skutku. Potem nowe monitorowane `DENY`, lokalna kwarantanna i Repair2: 2→1 z płatnego kontrprzykładu; nowa rodzina oraz dwa nowe, nieidentyczne Ychild z postcheck.
6. Zdalny receiver i lokalny ledger muszą mieć dokładnie cztery faktyczne trwałe efekty, dwie podpisane odmowy, dwa anulowane pending. Reconciliation po hipotetycznej utracie lokalnego ACK nie może dopisać drugiego fizycznego efektu.
7. Niezależny audyt bez importowania RUN, adapterów, kernel i JOIN policy przelicza: Dinic, SQL, podpisy JOIN i lease, serwerowe tabele skutków/odmów, chronologię przełączeń, naprawy H, wszystkie punkty certyfikowanych boxów i odbiorcę.
8. Seria 34 różnych manipulacji na odizolowanych kopiach, w tym 11 z przeliczeniem wybranych MAC/hash/łańcucha zdarzeń, musi zostać odrzucona **semantycznie**, a nie z powodu zepsutej instalacji.
9. Obie strony jednego testu TOCTOU mają być wykazane jako odrębne mechanizmy: zwykły canary-only w historii był poprawny, ale bez atomowego porównania generacji mógłby uruchomić stary efekt; nowy receiver odmawia. Nie twierdzić przewagi nad klasycznym CAS/fencing.
10. Instalacja native macOS musi przejść weryfikację 308 plików rodzica + kodu + wydania, jednorazowy zapis do nowego katalogu i ZIP z manifestem, bez zmiany C6J.

**STOP:** jakikolwiek brak dowodu, rozbieżność, błąd CRC/SHA, niezakwalifikowany negatyw, powtórne wykonanie lub niejednoznaczny wynik HTTP oznacza STOP. Nie ponawiać origin po wysłaniu niejasnego żądania. Wyniki lokalne nie są natywnym odbiorem C6K.
