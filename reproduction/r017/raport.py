"""Technical coverage of the filed text. Each row identifies a witness and its limits."""
ROWS=[
('1 a–c','VALUE_CONTROLLER_R013.py · sciezka','Jeden klient. Stan E1 miał wynik 47. Po ponownym użyciu niezależny odbiornik zapisał 47 przy zerze wywołań celu dla E2. Po wznowieniu fizyczny parser zwrócił −43 w tej samej wersji i kontekście.'),
('1 d–f','CONTROLLER_SCHEMA_C70.py · sciezka','W E2 zmieniły się wartość bezwzględna i znak. Sprawdzono trzy różne podstawienia, ich wartości przed i po przygotowaniu oraz trzy fizyczne odpowiedzi. Każde wznowienie ominęło A i B.'),
('1 g–i','RELATIONS_C6Z.py, LOCAL_ENGINE_R014.py · sciezka, odpowiedz','Cztery pozostałe modele łączą oba pola i odtwarzają obserwacje. Oba warunki potomne powstały po walidacji. Nowy zapis liczby dał pełną odpowiedź 47 z pamięci. Sąsiednia klasa zachowała swoje warunki.'),
('2','CONTROLLER_SCHEMA_C70.py · sciezka, pliki','Przy zgodnych stanach wybrano ostatni dopuszczalny punkt CP2. Powtórzono profil wyboru wcześniejszego punktu po zmianie wersji.'),
('3','CONTROLLER_SCHEMA_C70.py · pliki, R016/inna_wersja','Odtworzono scenariusze wcześniejszego zgodnego stanu, braku zgodnej wersji i kontekstu oraz zmiany podczas odczytu. Osobna próba R016 zachowała 413 i odrzuciła naprawę opartą na nieporównywalnych wersjach.'),
('4','CONTROLLER_C78.py · proby','Po próbach podzbiorów wykonano trzy fizyczne odczyty w punktach, dla których modele głosowały rozbieżnie. Dziennik zachowuje kolejność wyboru i odpowiedzi. Po każdej odpowiedzi pozostały tylko zgodne modele.'),
('5','VALUE_CONTROLLER_R013.py · sciezka, ordinary','W jednym dzienniku odtworzono kolejność wyłączenia po sprzeczności, fizycznych walidacji i aktywacji dwóch potomków. W innym przebiegu odczytano stan klasy podczas zatrzymanej naprawy.'),
('6','LOCAL_ENGINE_R014.py · ordinary, odpowiedz','Sprawdzono warunek G1 i zgodność modeli dla każdej komórki aktywnych zakresów. Porównano stan zdrowej klasy przed naprawą sąsiada, w jej trakcie i po wznowieniu.'),
('7','VALUE_CONTROLLER_R013.py · ordinary, R016/pierwszy_raz','Porównano wysłaną wartość z późniejszym odczytem. Zaobserwowany wyjątek wyłączył dotkniętą klasę. Kontrola okresowa może pominąć pierwszą zmienioną pisownię.'),
('8','RELATIONS_C6Z.py · proby, pliki','Trzy fizyczne odczyty zawęziły rodzinę z 8 do 4, 2 i 1. Końcowy warunek ma postać „początek odczytu + liczba żądanych bajtów ≤ rozmiar pliku”.'),
('9','SCHEMA_C70.py · sciezka, ordinary','Dla każdej fizycznej próby sprawdzono pola żądania i ich przeliczone reprezentacje wysłane do węzła.'),
('10','AUTHORITY_R010.py · sciezka, R016/inna_wersja','Żądanie spełniało G1, a wszystkie cztery modele przewidywały zgodność. Zmieniono sposób przekazania opcji. Punkt znalazł się poza zapisanymi zakresami. Klient dostał fizycznie obliczone 47. Sprawdzono także zmianę kontekstu.'),
('11','SCHEMA_C70.py · ordinary, punkty, sciezka','W zakresie zgodności czterech modeli klient otrzymał zapisaną wartość. W próbie plikowej rozbieżność głosów 4 do 4 skierowała żądanie do celu przy zerze wysyłek z pamięci.'),
('12','CONTROLLER_C81.py · punkty, ordinary','Na plikach wyłączono obu wcześniejszych potomków przed publikacją zawężonej rodziny i aktywacją dwóch nowych. Na parserze wyczerpanie czterech hipotez pozostawiło klasę wyłączoną, a następne żądanie trafiło do celu.'),
('13','CONTROLLER_C81.py · sciezka','Proces kontrolera, odbiornik i lokalne procesy usług wymieniły żądania i odpowiedzi. Wykonano cały przebieg punktu 1 na jednym komputerze.'),
('14','CONTROLLER_C81.py · sciezka, manifest','Ten sam zainstalowany program uruchomiono przez jego publiczny interfejs. Sprawdzono źródła z manifestem wydania i zachowanie po przerwaniu.'),
('15','P1_DLA_PROGRAMISTY.zip · manifest','Odczytano z systemu plików paczkę programu, sprawdzono jej sumę oraz sumy zainstalowanych źródeł. Na iMacu jest to lokalny zapis. Test programowy nie identyfikuje typu fizycznego urządzenia.'),
]
def render(result):
    host=result['environment']
    return '\n'.join([
    '# P1 R017. Odbiór techniczny punktów 1–15',
    '',f"Badane wydanie **P1_ODCZYT_R016**. Wykonanie R017 na {host['system']} ({host['arch']}, Python {host['python']}). Punktem odniesienia jest oryginalny odbiór R016 z iMaca. Nazwy w tabeli odpowiadają plikom w katalogach KOD i SLADY.",
    '','## Co można zamknąć','',
    'Każdy z 15 punktów ma dowód techniczny w przebadanym zakresie. Dla punktu 1 zapisano drogę od pierwszej dostawy do kolejnego klienta na jednym procesie węzła i jednej historii klasy. Warianty zależne, które wymagają różnych stanów świata, sprawdzono w odrębnych próbach na tym samym wydaniu. Punkty 13–15 dotyczą uruchomionego systemu, programu i jego zapisu.',
    '','| Punkt zgłoszenia | Miejsce w kodzie lub dowód | Co zaobserwowano |','|---|---|---|',
    *['| '+' | '.join(row)+' |' for row in ROWS],
    '','## Błędy i koszt','',
    'W odbiorze R016 na iMacu ten sam test dwóch pisowni dał R015 wynik 8/9, a R016 wynik 9/9. Oba wykonały parser 54 razy. Niezależny odczyt dał 9/9 przy 13 wywołaniach, w tym przygotowaniu. Dwie początkowe błędne wysyłki P1 pozostały w historii obu wersji. W wariancie bez wcześniejszego sygnału R016 zwrócił 23 poprawne odpowiedzi na 24. Dwie późniejsze błędne wysyłki i jedna błędna odpowiedź końcowa liczą różne zdarzenia.',
    '','## Zakres wniosku','',
    'Odbiór obejmuje skończone rodziny hipotez, jawnie określony podział klas, parser i fizyczne odczyty plików, procesy lokalne oraz zaufane usługi. Początkową dostawę mierzy osobny odbiornik SQLite. Numeracja i treść pochodzą z zachowanej kopii zastrzeżeń w wydaniu. Pomiar ustala zgodność działania z opisanymi czynnościami w tych warunkach. Optymalność dla dowolnego zadania, bezbłędność przy ukrytych zmianach i skutki prawne pozostają poza wynikiem.',
    '','## Co dalej','',
    'Rdzeń R016 może służyć jako wersja odniesienia dla kolejnego pomysłu. Przy dalszych zmianach warto osobno zachować wynik klienta, każdą wcześniejszą błędną wysyłkę i koszt węzła. Dowody z iMaca i bieżącego hosta mają w ZIP-ie osobne nazwy.',
    ''])
