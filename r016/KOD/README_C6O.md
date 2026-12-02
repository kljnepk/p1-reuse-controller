# P1 C6O — niepewny wynik zdalnego wykonania, rozliczany bez podwójnego skutku

Wersja badawcza P1, oparta **bez nadpisywania** na natywnym C6N.

Wspólna baza `MACHINE.sqlite` przechowuje wyniki P1 i oryginalny `l_outbox`. W C6O nie wydajemy Ychild na podstawie historycznych epok. Po ponownym przyłączeniu GRAPH, SQL i JOIN, GRAPH/SQL dostają nowe fizyczne źródła, świeże rewizje H i certyfikaty; JOIN — nadal bez H i reuse — wykonuje wyłącznie origin.

Dopiero wtedy kontroler wystawia nowe, certyfikowane intencje i powierza zapis skutku osobnemu trwałemu odbiorcy SQLite. Testuje fizyczne `SIGKILL`:

- **Przed COMMIT odbiorcy:** skutku nie ma; dopiero podpisane `ABSENT` upoważnia do ponowienia *z tym samym identyfikatorem*.
- **Po COMMIT odbiorcy, przed odpowiedzią HTTP:** skutek istnieje; podpisane `COMMITTED` pozwala odzyskać ACK bez powtórzenia.
- **Kontroler po odpowiedzi, przed lokalnym ACK:** odczyt trwałego odbiorcy odtwarza zapis ACK.
- **Niedostępny odbiorca:** stan pozostaje UNKNOWN, brak domyślnego ponawiania.
- **Zmieniona generacja:** wcześniej prawidłowy lease jest odrzucony bez skutku.

Po restarcie `recover_uncertain` **sam skanuje całą kolejkę REMOTE**. Nie otrzymuje od eksperymentu listy identyfikatorów do odzyskania. Ponowienie po podpisanym ABSENT jest opcją włączaną tylko dla udokumentowanego odbiorcy o trwałej idempotencji.

Wszystkie skutki idą przez `l_outbox`, `issues`, `certificates` i ten sam dziennik zdarzeń P1; to rozszerzenie tej maszyny, a nie niezwiązana usługa demonstracyjna. Podpisany status odbiorcy jest zapisany w historii razem z fizycznym świadectwem.

**Granice:** jeden zaufany host i trwała baza odbiorcy. Odbiorca waliduje podpisany lease, generację i niepowtarzalność operacji, **nie** pełny dowód matematyczny P1. Wynik ABSENT oznacza brak COMMIT w tym konkretnym autorytatywnym rejestrze; nie jest dowodem dla dowolnego API bez analogicznej gwarancji. Nie testujemy zaniku zasilania całego hosta, awarii dysku ani nieograniczonej liczby harmonogramów. To nadal `ASFILED=PARTIAL_NOT_FULL_P1`, nie dowód unikalnej przewagi nad klasycznym idempotentnym CAS.
