# P1 C6U — oczekujące operacje, późna sprzeczność i pusty H

Cel projektu: pełna implementacja P1 według przypiętego AS_FILED_SOURCE_C6L.txt. C6U jest kolejnym krokiem wykonawczym, nie deklaracją zakończenia pełnego P1.

Jeden plik P1_C6U_JEDEN_PLIK_R001_20261112.sh zawiera wydanie. Wymaga zaakceptowanego wyniku C6T w ~/implementacja_p1/do_odeslania, SHA 63014e9d1d83be48a6c5ab1c72628f2603dd3feaaf32978dd913d74e2694b2dc, oraz dotychczasowego Pythona >=3.10 w ~/Downloads/P1_GRID2OP_R016.108a_0ig/venv/bin/python. Dodaje nowy katalog i zachowuje bajtowo 390 plików poprzednika. Finder pokazuje wynik albo diagnostykę STOP. Nie nadpisuje wcześniejszego uruchomienia.

Kontroler C6U dziedziczy C6T. W jednym ciągłym przebiegu rozpoczyna od oryginalnego E1, naprawia pierwszą klasę, przygotowuje dwie rzeczywiste operacje, wysyła pierwszą i pozostawia drugą niewysłaną. Po zewnętrznej zmianie kontraktu późniejszy wynik odniesienia jest inny. Kontroler zachowuje wykonany skutek, atomowo unieważnia uprawnienia i anuluje niewysłaną operację, sam naprawia regułę do rewizji 3, a nowe żądania rzeczywiście korzystają z tej rewizji.

W dalszej części tego samego przebiegu drugi skutek następuje przed utratą procesu i przed lokalnym ACK. Po restarcie kontroler uzgadnia ten sam skutek z odbiorcą, bez drugiego wykonania. Kolejna zmiana kontraktu prowadzi do nieliniowej zależności, której zadany język nie potrafi opisać. Fizyczne obserwacje eliminują całą skonstruowaną rodzinę. Gałąź pozostaje wyłączona, a kolejne żądania trafiają do rzeczywistego węzła.

Wynik kwalifikacji C6U: dwa anulowane rzeczywiste pending, cztery zachowane skutki, dwie późne sprzeczności, jedna rekonsyliacja, dwa żądania wykonane fizycznie po pustym H i cztery rzeczywiste SIGKILL. 22 testy bramek; 77 falsyfikacji, w tym 13 z przeliczeniem hashów lub łańcucha. Osobno odtwarzana jest niezmieniona pełna próba C6T: dwie sytuacje, 35 testów, 70 falsyfikacji, dwa SIGKILL. Tych regresji nie przedstawiamy jako jednego epizodu C6U ani jako 57 odrębnych nowych mechanizmów.

Dalszy krok po odbiorze iMaca: macierz wymagań 1(a–i), 2–15 z przypisaniem do konkretnego kontrolera, stanu, śladu i testu odmowy. Każdy znaleziony brak staje się kolejnym zadaniem implementacyjnym. Rejestr GAP_REGISTER_C6U.json rozdziela pełny P1 od granic tej próby.
