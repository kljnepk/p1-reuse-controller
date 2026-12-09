# Procedura — combined

Z czystego checkoutu Git, zawierającego historyczny commit rodzica, uruchom:

```sh
python3 -I -B -S security/r016-authenticated-workers-r2/verify_variants.py --variant combined --work /ABS/PATH/TO/NEW/combined-acceptance
```

Procedura sprawdza manifest, rekonstruuje odrębne drzewo, weryfikuje jego pełną tożsamość i wykonuje pięć pierwotnych metod testowych z korektą wyłącznie fixture. Zapisuje log i receipt JSON. Szczegóły: [Runtime acceptance](ACCEPTANCE.md).

Historyczny wynik `testsRun=0` oraz wyniki osobnego suplementu 26/26 pozostają udokumentowane w `SECURITY-R2-002-RESULTS.md`. Oryginalny pakiet R2 i historyczne piny pozostają bez zmian.
