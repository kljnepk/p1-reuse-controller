# P1 C6M R001 — odzyskanie języka hipotez w trwałym kontrolerze

C6M rozwija ten sam kontroler C6L przez jawne dziedziczenie i rozszerzenie etapów naprawy. Nie zastępuje oryginalnych źródeł: wszystkie 298 plików kodu rodzica są przypięte SHA-256 i kopiowane bez zmian. R064A OPT, prywatny heldout i historyczne wyniki nie są otwierane ani nadpisywane.

## Nowa zdolność

Po rzeczywistym wyczerpaniu starej rodziny H kontroler zachowuje kontrprzykłady, wyznacza pola z zależności wcześniejszych H i z obserwowanego delta, a następnie konstruuje skończone wyrażenia liniowe o maksymalnie trzech polach i współczynnikach ±1. Progi powstają z płatnych kontrastów; nie są podawane kontrolerowi jako prawdziwa reguła. Jeśli nowe dane obalą również ten język, JOIN pozostaje OFF, a żądania mogą być obsługiwane fizycznym origin.

W badanym przebiegu kontroler sam wyprowadza:

`graph.credit - sql.locked >= 31 - sql.reserved`

Wcześniejszy język nie potrafi rozróżnić stanów o tych samych `graph.credit` i `sql.locked`, lecz różnych `sql.reserved`. Sama zgodność H nie daje jednak uprawnienia: przed aktywacją wymagane są płatne walidacje, osobny dowód zakresu i aktualne świadectwo wykonawcy.

## Jeden ciągły przebieg

- Dwie wcześniejsze naprawy C6L, z rzeczywistymi checkpointami i podzbiorami delta.
- Trzeci cykl uruchamia fizyczna niezgodność podczas kontroli Ychild już dostarczonego poprawnie przed zmianą. Poprzedni ACK zostaje zachowany.
- Nowy język przechodzi 3→2→1; po walidacji i certyfikacji powstają dwa nowe, semantycznie nieidentyczne wydania Ychild.
- Czwarte zdarzenie wykracza poza zadany język liniowy. H rzeczywiście staje się puste; stare świadectwa pozostają odwołane. Dwa kolejne żądania otrzymują odpowiedzi z fizycznego origin, nie z nieuprawnionego reuse.
- Cztery rzeczywiste przerwania SIGKILL dotyczą kontrolera, w tym zapisu nowego języka i okna ACK–postcheck. Usługi pozostają uruchomione.

## Granice

To nie jest nieograniczona synteza programów, nie jest to przewaga nad SOTA i nie jest to pełna kwalifikacja AS_FILED 1–15. Zmiany polityki wprowadza program badawczy; kontroler nie dostaje etykiety zmiany, ale oddzielny certyfikator zna przypięty kontrakt. Obowiązuje zaufany pojedynczy host, skończony zakres pól i brak testu restartu całego komputera. Niejednoznacznie zakończone płatne wywołanie nadal wymaga bezpiecznego zatrzymania, nie ślepego ponawiania.

## Odbiór i uruchomienie

Natywny rodzic C6L wymagany w `~/implementacja_p1/do_odeslania/`:
`P1_R070C6N_C6L_PERSISTENT_CAUSAL_CONTROLLER_R001_20261107_WYNIKI.zip`.

SHA-256: `c198f3e351e517dc1bcaae52e8491d2eb0c42d9a1ab6c5cec9dfc9f991635fcd`.

Nowy instalator sprawdza wszystkie 346 składników tego archiwum i 298 przypiętych źródeł przed wykonaniem. Zapisuje nową edycję append-only. Przy STOP nie uruchamiać tej edycji ponownie; zachować wynik diagnostyczny.

Podczas przygotowywania C6M natywny ZIP C6L nie był dostępny do odczytu w środowisku autora tej odpowiedzi. Lokalna kwalifikacja używała jawnie odtworzonego C6L z oryginalnego wydania i zweryfikowanego natywnego C6K. To nie jest ponowny audyt bajtów wyniku C6L z iMaca. Wydanie dla użytkownika dopuszcza wyłącznie powyższy natywny SHA, nie lokalny zamiennik.
