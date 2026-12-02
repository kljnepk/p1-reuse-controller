# P1 C81 R001 — trzy naprawy wznowienia

Wydanie z 17 listopada 2026. Bazą jest dokładny natywny wynik C78:
`P1_R070C80_C78_UNIFIED_POLICIES_R001_20261117_WYNIKI.zip`, SHA-256
`d77ea69d81526f91957b296a3d03c8933cd5b8bbbffa27a934d2b02514f1a0fc`.

## Cel i zmiana

1. B01: tożsamość próby podzbioru wynika z trwałego planu. Zapis próby,
   dowodu i postępu odbywa się w jednej transakcji. Poprawny częściowy zapis
   starego formatu można uzgodnić bez drugiej operacji fizycznej.
2. B02: adapter rozpoznaje tylko dokładną odmowę dzierżawy ze znanej,
   niezmienionej usługi C71. Usługa sprawdza istniejący skutek przed dzierżawą,
   a błąd dzierżawy wycofuje jej transakcję. Lokalny zapis odmowy, stanu próby
   i przejścia do fizycznego fallback jest atomowy. Wynik wyraźnie zachowuje
   odmowę i brak skutku. Nie powstaje fałszywe potwierdzenie ACK.
3. B03: oczekujący monitoring ma trwały plan. Po timeoutie ten sam identyfikator
   odbiera idempotentną odpowiedź. Zapis obserwacji i przejście do następnego
   stanu są atomowe. Numer próby nie rośnie przy odzyskiwaniu tej samej pracy.

Trzy aktualne pliki wykonawcze: CONTROLLER_C81.py, RUNTIME_C81.py,
OUTCOMES_C81.py. Pozostałe 617 źródeł/zasobów C78 zachowuje identyczne bajty.
Poprawki nie zmieniają języka hipotez, doboru prób, walidacji, częstotliwości
monitorowania ani treści usługi fizycznej. Wyniki bez odmów zachowują kontrakt C76.

## Co sprawdza uruchomienie

- Wszystkie 26 wcześniejszych scenariuszy pod sterownikiem C81, w tym 12
  strumieni/288 żądań, 42 wcześniejsze granice SIGKILL, 59 falsyfikacji i 30
  kontroli wykonawczych. Oczekiwane fizyczne oraz przyczynowe historie pozostają
  takie same, wraz z 14 historycznymi błędnymi skutkami w regresji.
- Dwa nowe scenariusze: ACTIVE i CONSENSUS. Każdy obejmuje wszystkie trzy
  naprawy, 15 rzeczywistych przerwań procesu, jeden rzeczywisty timeout,
  restart po każdej granicy oraz dwa końcowe restarty bez powielania danych.
- Osobny audyt baz, podpisanych odpowiedzi, rzeczywistych skutków, odmów
  oraz atomowości na zapisanych stanach po przerwaniu.
- 13 nowych kontroli na kopiach baz w pamięci i stubach transportu oraz
  10 prób falsyfikacji dowodów, odrzucanych przez niezależny audyt.

Łącznie: 72 przerwania SIGKILL, 2 timeouty, 69 falsyfikacji, 43 kontrole
wykonawcze. Są to różne kategorie sprawdzeń, nie niezależne próby statystyczne.
Podsumowanie PASS powstaje dopiero po ukończeniu i audycie całego planu.
Pliki raportów z odziedziczonych testów zachowują niektóre nazwy C78/C76;
aktualny punkt wejścia i skróty C81 są sprawdzane oddzielnie dla każdego procesu.

## Uruchomienie na iMacu

Pobierz jeden plik `P1_C81_JEDEN_PLIK_R001_20261117.sh` i uruchom komendę
z wiadomości, która sprawdza jego SHA-256 przed wykonaniem. Wymagany jest
Python 3.10 lub nowszy, bez dodatkowych bibliotek i bez pobierania zależności.

Domyślna baza: `~/implementacja_p1`. Natywny ZIP C78 musi pozostawać w
`do_odeslania`. Instalator odczytuje i weryfikuje całą paczkę bazową, po czym
tworzy nowy katalog `narzedzia/P1_C81_RECOVERY_R001_20261117`. Nie podmienia
poprzedniej wersji ani jej baz. Istniejący katalog docelowy powoduje STOP,
zamiast nadpisania pracy. Testy uruchamiają wyłącznie własne usługi na 127.0.0.1.

Wynik do odesłania:
`~/implementacja_p1/do_odeslania/P1_C81_RECOVERY_R001_20261117_WYNIKI.zip`.
W razie błędu podczas prób powstaje paczka `..._STOP_PELNE.zip` z pełnym
dotychczasowym materiałem. Na macOS skrypt wskazuje ją w Finderze.

`--bootstrap-only` sprawdza jedynie osadzony pakiet. Nie jest uruchomieniem
testów ani potwierdzeniem działania P1.

## Granice i kolejny krok

To naprawa trzech wykazanych błędów w referencyjnym profilu z zaufanymi usługami
na jednym komputerze. Nierozpoznana odpowiedź /commit lub utrata odpowiedzi
pozostaje niepewna; nie wolno zmieniać jej w zapewnienie o braku skutku.
Nowa instalacja nie migruje działającej bazy C78. Kontrola częściowego zapisu
starego formatu jest dodatkowym testem logiki na kopii, nie procedurą migracji.

C81 nie zapobiega 14 wcześniejszym błędnym skutkom, nie kompensuje ich i nie
usuwa ich z historii. Nie dowodzi odporności na wszystkie możliwe przerwania,
przewagi kosztowej ani generalizacji na niewidziane kombinacje zmiennych relacji.

Po odbiorze wyniku z iMaca następny etap to uczciwy pomiar pełnego odtworzenia
i checkpointu przy jednakowych wymaganiach poprawności, z rzeczywiście drogimi
obliczeniami A/B oraz rozliczeniem komunikacji, statusów, zapisu i czasu.

Po ludzku: P1 ma teraz umieć dokończyć przerwaną pracę, uczciwie obsłużyć odmowę
i nie wykonywać ponownie tego, co już jest zapisane. Najpierw potwierdzamy to
na Twoim komputerze; potem sprawdzamy, czy częściowe odtwarzanie daje przewagę.
