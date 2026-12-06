# Profile historyczne a regresje funkcjonalne

Nie zmieniono pinów ani oczekiwanych wyników. Poniższe wyniki pochodzą z wcześniejszego wykonania `reproduction/suite.py --suite all --jobs 1` na pełnym wariancie `main + Issue 01 + R2`; logi źródłowe są zachowane w raporcie Etapu 1.

| Profil | Obserwacja | Interpretacja |
|---|---|---|
| `unit` | 20 testów, 2 błędy: test negatywny `test_base_builder_regression_is_exposed_for_distinct_effect_id` oczekiwał wyjątku, którego nie otrzymał; test publikacji otrzymał SHA overlay `CONTROLLER_C6L.py` zamiast historycznego SHA. | Pierwszy to rzeczywista niezaliczona asercja o zachowaniu. Jej przyczyna i przypisanie do Issue 01 wymagają osobnego porównania z baseline; nie jest dowodem regresji R2. Drugi to historyczny pin źródłowy. Nie ukrywaj pierwszego pod etykietą „tylko pin”. |
| `r016` | Pin źródła R014 (`SERVICE_R014.py`/`LOCAL_ENGINE_R014.py`) nie pasuje. | Profil sprawdza bajty historycznego R016, podczas gdy R2 zmienia te moduły w wydzielonym wariancie. |
| `policy` | Fixture R015 odrzuca źródła usługi i silnika R014. | Historyczny pin R014, nie wynik scenariusza polityki R2. |
| `parser` | Odrzucono zmieniony `CI_GIT/run_ci.py` względem profilu R012. | Historyczna zależność R012 pozostała niezmieniona; R2 modyfikuje nowy wariant. |
| `git` | Odrzucono `KOD_GIT_R003/CONTROLLER_C6L.py` jako historyczne wejście. | Pin historycznego profilu nie uwzględnia wariantu nakładkowego. |
| `gtfs` | Odrzucono zmienioną zależność R006 `KOD/CONTROLLER_C6L.py` przed uruchomieniem pomiaru GTFS. | To nie jest wynik pomiaru GTFS; wcześniejszy błąd GTFS pozostaje niewyjaśniony. |

Pozostałe siedem profili zaliczyło się: `demo`, `quickstart`, `classes`, `values`, `files`, `r017`, `sql`. To rozdziela niezgodność pinów historycznych od wyników funkcjonalnych, ale nie dowodzi braku wszystkich regresji.

Osobno: oryginalny test R2 na obu wariantach zatrzymał się przed metodami testowymi na `PHYSICAL_FALLBACK` (`testsRun=0`). Jest to nierozstrzygnięta integracja/fixture R2, a nie zaliczony test ani potwierdzony błąd algorytmu R016.
