# P1 — R063A: zamknięcie audytu i pierwsza poprawka wykonawcza

Rewizja R001, 20.10.2026. Podstawa: właściwy nadesłany ZIP R063A, oryginalna
paczka R063A i wcześniejszy wynik R062A. Badanie kopii w środowisku asystenta,
nie bezpośredni dostęp do iMaca. Nie jest opinią prawną ani nowym benchmarkiem.

## 1. Odbiór i rzeczywiście wykonany audyt
Wynik: R063A_P1_COST_PROFILE_20261020_R001_WYNIKI.zip.
Rozmiar: 11 725 322 B.
SHA-256: a6260bd53a50769da7a09a553a488bbef2ab0167a171dbec7b897c26a6be7a18.
88 wpisów ZIP, w tym 87 plików objętych manifestem. CRC, pełna lista bez
zduplikowanych/niebezpiecznych wpisów, długości i wszystkie SHA-256: PASS.
32/32 plików paczki programu R063A jest identycznych z SOURCE w wyniku.
Paczka programu SHA-256: 9de16bf639eaf386b5aee045e170490effd77df934c8843b28b6682d52b474d0.

Ponownie wykonano WYŁĄCZNIE funkcję AUDIT_R063A.audit() na kopii danych. Raport
jest identyczny z przekazanym AUDIT_R063A.json. Nie ponawiano historycznego
profilowanego runnera ani usług HTTP. Przeliczono binding bezpośrednio z
przypiętego R062A (SHA c27749f60917f46a9c44e21880e5d8e31f62b5169b4f598f7fd8782ac2a36e8b):
zgodny z PREVIOUS_SEMANTIC_BINDING.json. Cztery bazy SQLite: integrity_check=ok.

Dodatkowo porównano pełne semantyczne tabele p1_branches/classes/executions/cycles,
checkpointy i payloady wszystkich zdarzeń P1 z R062A. Identyczne po zastąpieniu
losowych identyfikatorów checkpointów ich parami (źródło, etap) oraz pochodnych
identyfikatorów par E1/E2 ich jawnymi źródłami. Wyłączono wyłącznie kolumny czasu
utworzenia w SQLite; nie usuwano pól JSON. Dla każdego ramienia P1: 2 rodziny,
18 klas, 250 wykonań, 8 cykli, 582 checkpointy i 532 zdarzenia.

## 2. Wynik profilowania — bez nowego wniosku o korzyści
| Miara | MESH_1 P1_SINGLE | MESH_2 P1_SINGLE |
|---|---:|---:|
| Czas zadania z profilerem | 8,251847 s | 15,903749 s |
| JSON, czas własny nazwanych funkcji w głównym wątku | 4,471178 s | 9,214176 s |
| Udział tej pozycji w całym profilowanym zadaniu | 54,18396% | 57,93713% |
| json.loads | 2,900632 s / 6458 wywołań | 5,796723 s / 6718 wywołań |
| json.dumps | 1,568076 s / 7115 wywołań | 3,410751 s / 7115 wywołań |
| Store.get, czas łączny z JSON | 2,211298 s / 351 wywołań | 4,353299 s / 351 wywołań |
| Store.all, czas łączny z JSON | 0,553196 s / 243 wywołania | 0,870647 s / 243 wywołania |
| Obsługa H, czas własny nazwanych funkcji | 0,819197 s | 0,712762 s |
| Solver, czas w wątku usługowym | 0,145731 s | 0,663102 s |

Czasy Store.get/all NAKŁADAJĄ SIĘ z JSON. Nie wolno ich sumować. Czas solvera
w wątku usługowym nakłada się na oczekiwanie HTTP głównego wątku. Czas własny
wyklucza tylko inne opomiarowane zakresy; nie jest pełnym kosztem wszystkich
funkcji Pythona. Profiler dodaje narzut; tych czasów nie porównujemy bezpośrednio
z nieprofilowanym R062A lub z nowym R064A jako dowodu przyspieszenia.

VERSION_SPACE miał odpowiednio 1,132529/2,955289 s profilowanego zadania i
0,283161/0,978795 s JSON w głównym wątku. To pomocniczy profil, nie nowy ranking
opłacalności. Łącznie w czterech ramionach: 2268 HTTP, 389 origin, 768 żądań
roboczych, 4 błędne propozycje P1, 0 błędnych odpowiedzi wydanych.

## 3. Konkretny powtarzany koszt
RUN_R062A.arm_run przed każdym z 192 żądań wykonuje:
`initial=store.get('branches',bid)['state']=='INITIAL'`.
Store.get pobiera pełny dokument rodziny i wywołuje json.loads dla całej
historii, hipotez i obserwacji, choć ten fragment używa tylko napisu state.
Profile zbiorcze nie rozdzielały czasu tego miejsca od innych Store.get.
Nie twierdzimy, że całe 54–58% JSON można usunąć ani że ta jedna poprawka daje
taki zysk. Następny test ma ustalić rzeczywisty wpływ na pełne zadanie.

## 4. Wybrana poprawka R064A
Prywatny cache WYŁĄCZNIE napisu state, z ważnością sprawdzaną przez świeży
odczyt tego samego data_json z SQLite i dokładne porównanie całego tekstu.
Nie cachujemy mutable obiektów rodzin ani odpowiedzi P1. Nie rezygnujemy z
aktualnego SELECT, checkpointów, JSON historii, transakcji, walidacji czy audytu.
Zmiana stanu bez podbicia revision zostaje rozpoznana przez zmianę tekstu.
Po rollback i w snapshot transakcji odczyt ma tę samą widoczność co bazowy SQL.

To mała optymalizacja implementacyjna, nie nowy wynalazek. Całe pierwotne
zdobywanie reguły przez P1 pozostaje aktywne. Techniczna mapa zachowania rdzenia
znajduje się w paczce R064A. Architektoniczny pomysł wcześniejszej oceny wyuczonego
predykatu jest osobny i nie został potajemnie dołączony do tej optymalizacji.

## 5. Próba R064A
Osiem nowych zimnych wykonań P1_SINGLE: dwie pary BASE/OPT na każdym z dwóch
zamrożonych obciążeń, z przeciwną kolejnością w parze powtórzonej. Bez profilera,
z tym samym logowaniem i trwałością. Cały czas oraz CPU/RSS są raportowane.
Zaliczenie semantyki wymaga identycznych odpowiedzi, żądań HTTP, H, klas oraz
pełnych historii bazowych po jawnej normalizacji losowych identyfikatorów.
Zaliczenie pilotażowej hipotezy kosztowej wymaga przynajmniej 10% mniejszego
czasu w każdej parze. Wynik wolniejszy lub mieszany również jest zachowywany.

Nie mierzymy tu nowych konkurentów. Poprawa względem tej samej poprzedniej
implementacji nie oznacza jeszcze przewagi nad version-space lub solverem
certyfikatowym. Nie unieważniamy wyniku R062A. Dwa grafy i powtórzenia to nadal
znany materiał rozwojowy, nie ślepy dowód uogólnienia.

## Źródła
W ZIP R063A: PROFILE_R063A.json, ARM_RESULT.json w czterech katalogach ramion,
AUDIT_R063A.json, PREVIOUS_SEMANTIC_BINDING.json, pełne RAW_HTTP/RESPONSES,
SOURCE/frozen/RUN_R062A.py i P1_INTEGRATED_R060C.py. Wszystkie przeczytane w kopii.
W R062A: analogiczne ramiona, źródła i bazy. Własny odtworzony audyt jest w
P1_R063A_AUDYT_ODTWORZONY_20261020_R001.json.

Podstawa ogólnych reguł implementacyjnych (odczyt 20.10.2026):
https://www.sqlite.org/isolation.html — widoczność zmian i snapshoty.
https://docs.python.org/3.10/library/json.html — znaczenie deserializacji.
Nie są to źródła wyników eksperymentalnych P1. Nie wykonano nowego przeglądu
patentowego dla tej standardowej poprawki inżynierskiej.
