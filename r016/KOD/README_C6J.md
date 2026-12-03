# P1 C6J — monitorowanie nieoznajmionej zmiany JOIN (R001, 5.11.2026)

Nowy etap na bajtowo zweryfikowanym natywnym C6I. Zachowuje 263 oryginalne pliki kodu i wcześniejsze wyniki; uruchamia **świeże** fizyczne GRAPH, SQL i JOIN. Kontrolowany przez osobny proces administrator zmienia politykę JOIN w trakcie pracy, lecz **nie dostarcza komunikatu o zmianie** do mechanizmu monitorującego ani generatora H. Monitor ocenia parę fizycznych (punkt, etykieta, SHA świadectwa), **nie pola phase ani podpisu administracyjnego**. Pełen zapis fizyczny zachowuje phase, a zaufany certyfikator może zobaczyć podpis administratora dopiero po fizycznym wykryciu rozbieżności.

Nowy `BlindKernel` ma obowiązkową bramkę monitorującą dla każdego wydania JOIN. Każda **ograniczona partia** wymaga nowej płatnej sondy, zanim wyda Ychild. Późny `ALLOW→DENY` na identycznym punkcie skutkuje odwołaniem tylko certyfikatu JOIN, anulowaniem starego PENDING i zachowaniem historycznego poprawnego ACK. Fizyczny kontrprzykład monitorujący uczestniczy w naprawie H 4→2→1, bez powtórnego opłacania tej samej informacji. Po nowej certyfikacji i świeżym monitorze P1 dostarcza dwa nowe, nieidentyczne ze źródłem Ychild, sprawdzane po ACK.

### Uczciwy wynik porównania

Na zamrożonych przed zmianą 32 fizycznych punktach stara statyczna reguła ma 20 błędów, naprawiona H ma 0. Oracle wykonujący za każdym razem fizyczne origin też ma 0, lecz ponosi 32 dodatkowe wywołania. Uczący się adaptacyjnie z identycznych hipotez i danych może dorównać P1. **Nie wykazano unikalnej przewagi nad SOTA**. Nową zdolnością operacyjną jest kontrolowane, lokalne wyłączenie i odtworzenie bez przedwczesnego reuse w ramach określonych partii.

### Ograniczenia

**Nie jest to dowolny, nieznany dryf.** Administrator testu zna moment zmiany, a końcowe świadectwa JOIN nadal zawierają podpisane pole `phase`. Kontroler nie używa go do wykrycia, ale nie jest to pełna niezależność od zaufanego programu. Pomiędzy sondą a wydaniem w tej samej partii może wystąpić kolejna niezaobserwowana zmiana — żadne twierdzenie o bezpieczeństwie w takim przedziale nie jest wysuwane. Badamy jedną zmianę, na jednym hoście, w domenie o ograniczonych polach, ze znanym certyfikatorem. AS_FILED nadal częściowe; brak zdalnej atestacji, wielohostowego CAS i przewagi wobec najlepszego obecnie adaptacyjnego rozwiązania.
