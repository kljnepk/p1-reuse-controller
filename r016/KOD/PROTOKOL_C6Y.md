# Protokół C6Y

## Granica decyzji

OBSERVATION_SCOPE_C6Y.ObservationJoin korzysta z transportu MultiJoin, lecz nadpisuje make_proof. Nie wywołuje prywatnego certyfikatora JOIN ani funkcji prawdy. Numer generacji z fizycznej odpowiedzi jest nieprzezroczystym identyfikatorem kontekstu, nie selektorem ukrytej reguły. Metadane źródła służą wiązaniu tożsamości, nie przewidywaniu odpowiedzi.

Każde uprawnienie wiąże digest H, dowodów opłaconych prób, walidacji, reprezentatywnej siatki, zakresu, rodziców, epoki, rewizji i konkretnego zapisanego wyniku. Pole universal_equivalence_claim ma obowiązkowo wartość false. Stare certyfikaty nie są przemianowywane. Zakres nie dopuszcza pustego H ani rozbieżności; gałąź OFF i fizyczny fallback zachowują dotychczasowe znaczenie.

## Kontrole

OracleCallGuard jest uzbrajany przed inicjalizacją odziedziczonego kontrolera; pułapkuje znane historyczne funkcje make_proof/truth/label. Zamknięcie wymaga nadal uzbrojonego strażnika. y_boots i zdarzenia wiążą każde uruchomienie z rzeczywistymi hashami nowych plików. Przerwane SIGKILL uruchomienia mają stan ARMED, prawidłowo zakończone CLOSED. To kontrola operacyjnego użycia w przypiętym programie, nie sandbox przeciw kodowi wrogiemu.

AUDIT_C6Y ponawia audyty wszystkich 11 scenariuszy, następnie niezależnie rekonstruuje 24 uprawnienia i wiąże każdy start kontrolera. Audyt zna prawdziwą regułę usługi i może odrzucić błędny wynik; nie dostarcza jej kontrolerowi. Zagnieżdżone raporty historyczne zachowują dawne etykiety certyfikatora; rzeczywisty profil i hash aktualnego kontrolera opisuje AUDIT_SUITE_C6Y.json.

SELFTEST_C6Y zachowuje 114 wcześniejszych asercji. Jedynie fabryka adaptera w odziedziczonym teście dispatch_binding otrzymuje obecny ObservationJoin; nie zmienia to kodu bramki ani oczekiwanych odmów. Dodatkowe 22 przypadki sprawdzają prawdziwe uprawnienie, odrzucenie starego rodzaju, uszkodzenia H/dowodów/kontekstu/walidacji, niekompletną siatkę, złą kotwicę, rozbieżność, pułapkę na rzeczywiste wywołanie starego oracle oraz odmowę drugiego kontrolera przed I/O.

NEGATIVES_C6Y ponawia 330 mutacji i dodaje 12 dotyczących pochodzenia uprawnienia oraz strażnika. Łącznie 342, w tym 81 z ponownym przeliczeniem powiązań. Mutacja musi zmienić dane, a odmowa pochodzić z jawnej asercji audytu. Nie zalicza się przypadkowego błędu programu.

## Odbiór

Macierz zawiera wstęp punktu 1, dziewięć kroków a–i i czternaście pozycji 2–15. Każda wskazuje kod, dowód, odmowę i granicę. C6Y jest poprawką konkretnej zależności ujawnionej przy końcowym odbiorze, nie automatycznym rozszerzeniem wymagań o produkt, migracje, wielohostowość czy SOTA. Odbiór natywny musi rozstrzygnąć pełny profil techniczny P1; nie jest konkluzją prawną.
