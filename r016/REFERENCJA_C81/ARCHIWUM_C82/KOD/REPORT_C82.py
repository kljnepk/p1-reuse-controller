"""Render the completed C82 evidence; plotting dependency is analysis-only."""
import base64,html,json,statistics
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

root=Path(__file__).resolve().parent.parent;out=root/'ANALYSIS';out.mkdir(exist_ok=True)
audit=json.loads((out/'AUDIT_C82.json').read_text());data=json.loads((out/'EPISODES_C82.json').read_text())
summary=audit['summary'];high=summary[-1];methods=['FULL','CP2','MEMO'];labels={'FULL':'Pełne odtwarzanie','CP2':'Checkpoint CP2','MEMO':'Zwykłe memo'}
def f(x,n=3):return f'{x:.{n}f}'.replace('.',',')
def integer(x):return f'{int(x):,}'.replace(',',' ')
fig,axes=plt.subplots(1,2,figsize=(11.6,4.4),layout='constrained')
colors={'FULL':'#52627b','CP2':'#006d77','MEMO':'#b95a27'}
for ax,metric,title in zip(axes,['total_seconds','acquisition_seconds'],['Cała badana diagnoza, z syntezą hipotez','Zebranie 17 obserwacji, bez syntezy']):
    for m in methods:
        med=[s['methods'][m][metric] for s in summary]
        ax.plot(range(5),med,'o-',label=labels[m],color=colors[m],linewidth=2)
        for i,s in enumerate(summary):
            vals=[r[metric] for r in data if r['rows_per_stage']==s['rows_per_stage'] and r['method']==m]
            ax.vlines(i,min(vals),max(vals),color=colors[m],alpha=.4)
    ax.set_xticks(range(5),['0','128','2 048','32 768','131 072']);ax.set_xlabel('Liczba wierszy w każdym z dwóch etapów')
    ax.set_ylabel('Sekundy');ax.set_ylim(bottom=0);ax.set_title(title,fontsize=11);ax.grid(axis='y',alpha=.2)
axes[0].legend(frameon=False,fontsize=9,loc='upper left')
fig.suptitle('P1 · C82 — checkpoint oszczędza pracę; proste memo pozostaje silnym punktem odniesienia',fontsize=12)
fig.savefig(out/'WYKRES_C82.png',dpi=170);fig.savefig(out/'WYKRES_C82.svg');plt.close(fig)
table='\n'.join('| '+integer(s['rows_per_stage'])+' | '+' | '.join(f(s['methods'][m]['total_seconds']) for m in methods)+' |' for s in summary)
ratio=high['FULL_over_CP2']['median_paired_ratio'];memo_ratio=high['FULL_over_MEMO']['median_paired_ratio']
cpbytes=high['methods']['CP2']['json_application_body_bytes'];fullbytes=high['methods']['FULL']['json_application_body_bytes']
text=f'''# P1 — C82. Pomiar kosztu diagnozy i wnioski

17 listopada 2026 · ukończony pomiar w środowisku Linux · źródło przypadku: natywne C81 z iMaca.

## Wynik, który możemy dziś obronić

Checkpointy zmniejszają koszt ponownego wykonywania wcześniejszych etapów, gdy te etapy są odpowiednio kosztowne. W najcięższym wariancie cała badana diagnoza była około **{f(ratio,2)}× szybsza** niż pełne odtwarzanie. Jednak zwykłe zapamiętywanie agregatów było jeszcze szybsze: **{f(memo_ratio,2)}×** względem pełnego odtwarzania. Oba współczynniki to mediany sześciu ilorazów z porównań parami, a nie ilorazy median z tabeli.

To potwierdza lokalną korzyść z ponownego użycia obliczeń. Nie wykazuje szczególnej przewagi P1 nad dobrym prostym cache. Przy tanim przygotowaniu danych checkpoint nie dał stabilnego przyspieszenia.

## Co zrobiliśmy i dlaczego

Z zapisów C81 wzięliśmy jeden rzeczywisty dla tamtego eksperymentu epizod: punkt referencyjny E1, sprzeczną obserwację E2 i 15 prób zmiany podzbiorów pól. To 17 znanych obserwacji. Ich pochodzenie porównaliśmy bajt po bajcie z przesłanym natywnym archiwum C81.

Zbudowaliśmy osobny adapter pomiarowy. Dwa wcześniejsze etapy odczytują CSV, sprawdzają liczby całkowite i obliczają osiem zestawów ważonych momentów. Agregaty wyznaczają skalę i przesunięcie przygotowanych danych. Końcowa usługa sprawdza ich spójność i podpisy oraz zwraca oryginalną etykietę decyzji. Koszt powstaje z rzeczywistego parsowania i liczenia; nie dodawaliśmy sztucznych opóźnień.

Porównaliśmy trzy sposoby wykonania tych samych obserwacji:

- **FULL:** dwa etapy przygotowania wykonują agregację od początku przy każdej obserwacji.
- **CP2:** pełne wykonanie E1 i E2; następnie 15 prób z checkpointu E1. Wybór checkpointu wykonuje niezmieniona funkcja z C81. Każda próba ma po dwa sprawdzenia aktualności po stronie klienta i końcowej usługi.
- **MEMO:** zwykłe zapamiętanie agregatów wejścia. Klucz obejmuje tożsamość danych, wersję, epokę usługi i kod agregacji. Nie zapamiętuje końcowych decyzji, nie używa hipotez P1 do obsługi żądań. Dalszą syntezę hipotez wykonuje identycznie jak pozostałe warianty.

Na końcu każdego epizodu uruchomiliśmy oryginalny, niezmieniony syntezator relacji P1. Wszystkie warianty musiały uzyskać te same przygotowane dane, etykiety oraz tę samą rodzinę pięciu hipotez. Samo podobieństwo końcowej etykiety nie wystarczało.

To jest **pomiar komponentu diagnozy** w nowym adapterze obciążenia. Nie uruchamialiśmy ponownie całego sterownika C81 z jego obsługą skutków, monitorowaniem, odwołaniami i odzyskiwaniem po awariach. Adapter ma deklarowane zależności kalibracji i inne przygotowanie danych niż oryginalny profil. Nie należy przenosić tych czasów na całą maszynę P1.

## Czasy

Mediany z sześciu powtórzeń. Sekundy obejmują E1, E2, 15 prób, wymagane zapisy i syntezę hipotez.

| Wiersze danych na etap | FULL | CP2 | MEMO |
|---:|---:|---:|---:|
{table}

Przy 131 072 wierszach na etap CP2 wygrał z FULL w 6/6 porównań; zakres przyspieszeń wyniósł {f(high['FULL_over_CP2']['min'],2)}–{f(high['FULL_over_CP2']['max'],2)}×. MEMO wygrał z CP2 w 6/6 porównań. Przy 0 i 128 wierszach CP2 wygrał z FULL odpowiednio tylko 1/6 i 2/6 razy. To obserwacje z sześciu par, bez deklaracji uniwersalnego progu opłacalności ani formalnej istotności statystycznej.

Sama synteza hipotez zajmowała około 0,7 s w każdym wariancie. Przy największym obciążeniu zebranie obserwacji trwało medianowo {f(high['methods']['FULL']['acquisition_seconds'])} s dla FULL, {f(high['methods']['CP2']['acquisition_seconds'])} s dla CP2 i {f(high['methods']['MEMO']['acquisition_seconds'])} s dla MEMO. To wyjaśnia, dlaczego oszczędność wcześniejszych etapów nie przekłada się proporcjonalnie na czas całej diagnozy.

## Skąd bierze się różnica

| Praca na jeden epizod | FULL | CP2 | MEMO |
|---|---:|---:|---:|
| Pełne agregacje plików źródłowych | 34 | 4 | 2 |
| Zapytania HTTP protokołu | 51 | 81 | 51 |
| Zapytania do końcowej usługi | 17 | 17 | 17 |
| Dodatkowe sondy pomiaru CPU, poza czasem zadania | 6 | 6 | 6 |
| Przetworzone wiersze, największe wejście | 4 456 448 | 524 288 | 262 144 |

CP2 ogranicza pełne agregacje o 88,2%, ale zwiększa liczbę zapytań protokołu o 58,8%. MEMO redukuje agregacje o 94,1% i zachowuje 51 zapytań. W tym obciążeniu większość przygotowania zależy wyłącznie od stałego źródła kalibracji, dlatego prosta pamięć pośrednia ma bardzo dobre warunki działania. Właśnie po to została dodana jako mocny punkt odniesienia.

Widać też korzyść w rozmiarze zapisów. Dla największego wejścia mediana sumy treści żądań i odpowiedzi JSON wynosiła około {f(fullbytes/1000,1)} kB dla FULL oraz {f(cpbytes/1000,1)} kB dla CP2, czyli o {f((1-cpbytes/fullbytes)*100,1)}% mniej. Końcowe pliki SQLite miały odpowiednio 569 344 i 319 488 bajtów. To pomiar tego adaptera i jego sposobu zapisywania potwierdzeń. Nie mierzy całego ruchu TCP/HTTP ani fizycznych zapisów na dysk; nie dowodzi wyjątkowości mechanizmu P1.

Łącznie wykonano 5 490 zapytań roboczych HTTP oraz 540 sond CPU: razem 6 030. Wszystkie koszty protokołu są uwzględnione w porównaniu; sondy techniczne pokazano osobno.

## Sprawdzanie błędów

- 30 porównań parami trzech metod, 90 epizodów, 1 530 odtworzonych obserwacji: zgodność etykiet i przygotowanych danych we wszystkich przypadkach.
- Ten sam wynik diagnozy w 90/90 epizodach. Osobny audytor, bez importowania implementacji eksperymentu i syntezatora P1, ponownie wyznaczył rodzinę pięciu zgodnych hipotez metodą granic wartości ALLOW/DENY.
- Siedem kontroli adaptera: odrzucenie uszkodzonego przygotowania, skrótu checkpointu, zmiany pól, starego checkpointu po stronie klienta i serwera, unieważnienie memo po zmianie wersji oraz odmowa przy sfałszowanym podpisie.
- Sześć celowych fałszerstw dowodów zostało odrzuconych. Obejmowały błędną etykietę i przygotowane dane z ponownie wyliczonym podpisem i skrótami, ukryte zapytanie statusu, ukrytą agregację, błędny kontekst cache i inną rodzinę hipotez.
- Wszystkie 649 plików kodu i zasobów C81 zachowało dokładne bajty z archiwum macOS. C82 jest osobnym eksperymentem; nie zmieniał polityki uczenia ani monitorowania P1.

Podczas budowy adaptera wykryliśmy kolizję nazwy funkcji HTTP z modułem Pythona. Poprawka została wykonana przed zamrożeniem kodu i przed właściwą serią. Próby uruchomieniowe nie wchodzą do wyników. Nie znaleziono nowego błędu produkcyjnego C81 w zakresie tego pomiaru; ten eksperyment nie był ponownym pełnym audytem C81.

## Czego wynik nie załatwia

1. **Nie usuwa 14 błędnych skutków z wcześniejszego pełnego przebiegu:** 12 początkowych i 2 późniejszych. Poprawna informacja o błędzie nie jest jego zapobiegnięciem. W C82 nie wykonywaliśmy oryginalnego toru tych skutków.
2. **Nie dowodzi uczenia nowych zależności:** 17 współrzędnych i ich etykiety są znane z C81. Różne ziarna zmieniają dane kalibracji, ale nie zamieniają tego w nowy sprawdzian uogólniania.
3. **Nie dowodzi przewagi nad prostym cache:** w największym wariancie MEMO był szybszy od CP2 we wszystkich sześciu parach. Drobnych różnic na małych wejściach nie należy nadinterpretować.
4. **Nie jest pomiarem iMaca ani rzeczywistego wdrożenia:** pojedynczy host Linux, lokalne HTTP, dane syntetyczne, stały kontekst, dozwolona ciepła pamięć plików systemu. Nie mierzono sieci zdalnej, poboru energii ani kosztu pieniężnego.
5. **Nie zrównuje zachowania metod podczas dowolnych awarii:** w czasie pomiaru kontekst był niezmienny, źródła zadeklarowane jako niezmienne w danej wersji. Kontrole unieważnienia wykonano osobno. Nie było kompletnego badania równoczesnych zmian, przerw sieci i restartów.

Kolejność wszystkich sześciu permutacji FULL/CP2/MEMO była zrównoważona na każdym poziomie kosztu, a bloki przemieszane. Metody wykonywano kolejno na tych samych danych. Kod, wejściowy przypadek i plan zostały zamrożone przed właściwą serią. Czas obejmuje zapisy checkpointów, memo, potwierdzeń i syntezy. Wyłącza uruchamianie usług, generowanie CSV, sondy CPU, niezależny audyt i tworzenie raportu. Rozmiary SQLite są rozmiarami plików po wykonaniu, nie licznikiem operacji zapisu.

## Proponowana dalsza droga

Rekomenduję jeden następny eksperyment nad **możliwościami i poprawnością**: sprawdzić, czy P1 potrafi bezpiecznie zastosować wyuczoną zależność do nowych kombinacji danych, dla których zwykłe memo nie ma gotowego wyniku. Porównanie powinno zawierać pełne wykonanie, silne zwykłe memo i P1, z tą samą semantyką wyniku i skutku. Zestaw oceny musi zostać odłożony przed uczeniem; znane przypadki wykorzystane do napraw nie mogą udawać nowego sprawdzianu.

Warunek przyjęcia: brak błędnych skutków w zadeklarowanym zestawie oraz wykazana przewaga na nowych kombinacjach — w liczbie fizycznych sprawdzeń, czasie lub osiągalnej obsłudze przy danym budżecie. Przypadki niepewne muszą być jawnie odmówione albo skierowane do pełnego wykonania. Liczymy także koszt sprawdzenia, odmowy i aktualizacji po zmianie warunków. Dotychczasowe 14 błędów pozostaje oddzielnym obowiązkowym zestawem regresji; ewentualna naprawa wymaga nowego wykonania, bez przepisywania wcześniejszej historii.

Jeżeli P1 przejdzie taki sprawdzian, będzie to mocniejsza podstawa dalszej pracy nad jego własnym mechanizmem. Jeśli nie, wynik powinien kierować naprawą brakującego elementu, a nie kolejnym zwiększaniem ciężaru benchmarku. C82 jest zakończone; następnego eksperymentu ani modyfikacji produkcyjnych jeszcze nie rozpoczęto.

Po ludzku: sprawdziliśmy, czy opłaca się wracać do zapisanego miejsca w obliczeniach. Przy ciężkiej pracy — tak. Ale w tym zadaniu zwykłe zachowanie gotowych agregatów wystarczyło jeszcze lepiej. Teraz warto sprawdzić, czy P1 umie bezpiecznie zrobić coś, czego samo zapamiętywanie nie daje.
'''
(out/'RAPORT_C82.md').write_text(text)
# Small deterministic renderer for this document's paragraphs, headings, lists and tables.
import re
def inline(s):return re.sub(r'\*\*(.*?)\*\*',r'<strong>\1</strong>',html.escape(s))
lines=text.splitlines();parts=[];i=0
while i<len(lines):
    s=lines[i]
    if not s:i+=1;continue
    if s.startswith('# '):parts.append('<h1>'+inline(s[2:])+'</h1>');i+=1;continue
    if s.startswith('## '):parts.append('<h2>'+inline(s[3:])+'</h2>');i+=1;continue
    if s.startswith('|'):
        block=[]
        while i<len(lines) and lines[i].startswith('|'):block.append(lines[i]);i+=1
        cells=lambda line:[v.strip() for v in line.strip('|').split('|')]
        parts.append('<div class="table"><table><thead><tr>'+''.join('<th>'+inline(v)+'</th>' for v in cells(block[0]))+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+inline(v)+'</td>' for v in cells(line))+'</tr>' for line in block[2:])+'</tbody></table></div>')
        if 'Wiersze danych' in block[0]:parts.append('<figure><img alt="Czas diagnozy dla trzech metod i pięciu rozmiarów danych" src="data:image/png;base64,'+base64.b64encode((out/'WYKRES_C82.png').read_bytes()).decode()+'"><figcaption>Punkty: mediany. Pionowe kreski: minimum–maksimum sześciu powtórzeń. Oś rozmiaru jest kategoryczna.</figcaption></figure>')
        continue
    if s.startswith('- ') or re.match(r'^\d+\. ',s):
        ordered=bool(re.match(r'^\d+\. ',s));tag='ol' if ordered else 'ul';parts.append('<'+tag+'>')
        while i<len(lines) and ((bool(re.match(r'^\d+\. ',lines[i]))) if ordered else lines[i].startswith('- ')):
            parts.append('<li>'+inline(re.sub(r'^\d+\. |^- ','',lines[i]))+'</li>');i+=1
        parts.append('</'+tag+'>');continue
    paragraph=[]
    while i<len(lines) and lines[i]:paragraph.append(lines[i]);i+=1
    parts.append('<p>'+inline(' '.join(paragraph))+'</p>')
css='''body{font:17px/1.6 system-ui,sans-serif;color:#1c2c38;background:#f2f5f6;margin:0}main{max-width:1000px;margin:36px auto;padding:42px 52px;background:white;border-top:8px solid #006d77;border-radius:5px}h1{font-size:34px;line-height:1.2}h2{font-size:24px;margin-top:42px;color:#005963}strong{color:#143e47}li{margin:9px 0}table{border-collapse:collapse;width:100%;font-size:15px}th,td{padding:10px 13px;border-bottom:1px solid #c9d9de;text-align:right}th:first-child,td:first-child{text-align:left}th{background:#e8f3f4}.table{overflow-x:auto}figure{margin:28px 0}img{width:100%}figcaption{font-size:13px;color:#556875}@media(max-width:700px){main{margin:0;padding:24px}h1{font-size:28px}}@media print{body{background:white}main{margin:0;padding:0;border:0}h2{break-after:avoid}table,figure{break-inside:avoid}}'''
document='<!doctype html><html lang="pl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>P1 C82 — pomiar i wnioski</title><style>'+css+'</style><main>'+''.join(parts)+'</main></html>'
delivery=root.parent/'deliverables';delivery.mkdir(exist_ok=True)
path=delivery/'P1_C82_POMIAR_I_WNIOSKI_20261117.html';path.write_text(document)
print(path)
