# P1 C6N R001 — trwałe, kontrolowane wznawianie usług origin

Ta edycja **rozwija źródłową maszynę C6M**, zamiast podmieniać jej algorytm lub usuwać historyczne H. Weryfikuje 311 odziedziczonych plików kodu oraz manifest 371 plików natywnego C6M. Oryginalny ZIP pozostaje nietknięty. Nowe wykonanie pracuje na jego kopii stanu i na dwóch kolejnych zestawach świeżo uruchomionych fizycznych usług GRAPH, SQL i JOIN.

Po poprzednim zakończeniu usług historyczne epoki, H, Ychild i ACK są dowodami przeszłości, nie nowymi uprawnieniami. Dwa razy nowy nadzorca:

1. Nie przyłącza się, jeżeli w bazie pozostał zdalny skutek o niepewnym statusie, aktywny certyfikat albo nierozliczona naprawa.
2. Uruchamia trzy **rzeczywiste usługi** na nowej generacji, zapamiętuje stare i nowe epoki; odwołuje poprzednie uprawnienia i wygasza ich rodzinę.
3. Fizycznie powtarza E1/E2 i dwa anchory w GRAPH i SQL, uznaje dotychczasowe H **tylko za hipotezy kandydujące**, a po nowym potwierdzeniu i rekonstrukcji osobnych dowodów dopuszcza nowe wydania.
4. Wydaje po dwie odpowiedzi GRAPH i SQL i sprawdza je fizycznie po ACK. JOIN jest po C6M poza zadeklarowanym językiem: pozostaje **bez reuse**, z płatnym origin.
5. Wyłącza epoki i rodziny przed kolejną sesją. Historyczne ACK i ślady nie są nadpisywane.

Niezależny audyt oblicza nowe wyniki grafowe algorytmem Dinica, sprawdza SQL i JOIN poprzez źródła/odbiorniki i MAC, pochodzenie certyfikatów, różne epoki, semantykę historii i niezmienność bajtów rodzica. 20 kontrolowanych fałszerstw ma zostać odrzuconych.

## Granica

To **dwa kontrolowane restarty całego zestawu usług po rozliczeniu wcześniejszych operacji**. Nie symuluje nagłego zaniku zasilania przy niezidentyfikowanym zdalnym skutku. W takim przypadku mechanizm odmawia automatycznego wznowienia. Nie odzyskujemy JOIN z pustym H wbrew świadectwom. Brak dowodu odporności na obcy, wrogi serwer, dowolny drift, system wielohostowy i brak przewagi nad odpowiednim najlepszym konkurentem.

Status źródłowy nadal `ASFILED=PARTIAL_NOT_FULL_P1`.
