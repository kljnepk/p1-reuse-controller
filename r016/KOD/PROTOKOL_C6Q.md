# C6Q — prerejestracja źródłowych zastrzeżeń 11–12 w jednym kontrolerze

**Źródło:** P.457011 AS_FILED 1–15, niezmienione; natywny C6P o SHA256 `327b00386d49d690a5c2645c42736b617b0dcb45293446e3d933cc5154f1284a`.

## Warunek naukowy

1. E1/ślad/Y1/K1/G1 i trwałe błędne użycie Y1 dla E2 **przed** jego fizycznym Y2; wszystkie etapy 1(a–f) fizyczne, 7/7 niepustych masek Δ.
2. Po Δ dwa zgodne H pozostają *celowo aktywne* i każda jest zgodna z całą fizyczną historią. Kontroler nie wymusza jednoelementowej rodziny przed pierwszymi dziećmi.
3. Dwa fizycznie walidowane i niezależnie certyfikowane potomne warunki wymagają **G1 + zgodności wszystkich H z przypisanym źródłowym wynikiem**. Dwa nieidentyczne Ychild są rzeczywiście dostarczone przed późniejszym fizycznym pomiarem.
4. Żądanie wewnątrz prawidłowego zakresu rodziców, lecz z rozbieżnymi prognozami aktywnych H, nie wykonuje reuse. Musi wykonać płatny origin. Tylko zarejestrowana odpowiedź z tego źródła może rozstrzygnąć 2→1.
5. Poprzednie świadectwa potomne są unieważnione **zanim** nowa rodzina H zostanie opublikowana. Dwa nowe Ychild na rev3 przechodzą fizyczny post-check. Płatny fallback poza klasami jest zachowany. GRAPH i SQL pozostają bez zmian.
6. Niezależny audyt bez importu kontrolera albo generatora przelicza fizyczny graf Dinicem, SQL, podpisane JOIN, linię pochodzenia H, wszystkie certyfikowane punkty i kolejność zdarzeń. Wszystkie zaplanowane mutacje semantyczne muszą zostać odrzucone.

## Granice

W jednym przebiegu nie pojawia się rzeczywiste oczekujące, lecz niezatwierdzone wydanie rev2; zmiana jest atomowa i odwołuje stare certyfikaty, lecz liczba anulowanych pending wynosi zero. Nie ma pustego H ani negatywnej wersji checkpointu w tej samej sesji. Przyjmujemy tylko ten zadeklarowany zakres; żadnego `FULL_ASFILED` ani wyższości nad SOTA.
