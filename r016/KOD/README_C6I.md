# P1 C6I R001 — późna utrata ważności Ychild, wersjonowanie, lokalna naprawa

**Cel:** trzy świeże fizyczne źródła `GRAPH`, `SQL`, `JOIN`; jedna zaufana lokalna baza i wspólne jądro P1. C6H pozostaje nienaruszonym natywnym rodzicem.

1. Rodzina JOIN rev1 ma dwa H i certyfikowany obszar `ALLOW`. Fizyczne Y1 od E1 jest przypisane nowemu stanowi semantycznemu przez **Ychild**, a wynik otrzymuje trwały ACK. W chwili wydania odpowiedź jest prawdziwa.
2. Drugie wydanie w rev1 pozostaje `PENDING`. Administrator kontrolowanego testu zmienia fizyczną politykę JOIN z fazy 0 na fazę 1, bez informowania generatora H. Adaptujący się certyfikator zna wersję i już przed kolejnym origin odmawia dostarczenia `PENDING`, ponieważ stary proof przestał być aktualny.
3. Płatny test **po** wcześniejszym ACK pokazuje, że jego `ALLOW` jest **teraz** `DENY` dla tego samego stanu. To późna utrata ważności, nie dowód błędnego wydania w momencie dawnego ACK. Stary ACK jest historycznie nienaruszony.
4. Kernel odwołuje tylko certyfikat JOIN rev1 i anuluje oczekującą odpowiedź. GRAPH i SQL zachowują aktywne klasy. Z fizycznych kontrprzykładów powstaje nowa rodzina 4→2→1 i operator `graph.credit - sql.locked >= 28`.
5. Rewizja 3 wymaga **nowych**, niezależnie certyfikowanych Ychild dla `ALLOW` i `DENY`, nowych dostarczeń i dwóch późniejszych zgodnych origin. Poza klasą wykonuje fizyczny fallback.

**Zasadnicze ograniczenia:** zmiana polityki jest kontrolowana i widoczna administratorowi oraz zaufanemu certyfikatorowi, nie jest to zewnętrzne nieznane black-box. Znamy program, obie domeny i regułę dowodową. Nie testowaliśmy wszystkich wersji i kontekstów, konkurencji między hostami, prywatnego heldout ani przewagi SOTA. AS_FILED pozostaje `PARTIAL`, nie pełny P1.

**Bezpieczeństwo danych:** oryginalne 290 plików C6H i 254 źródła kodu są weryfikowane SHA-256, a następnie czytane wyłącznie do nowej, unikalnej gałęzi. Nie zmieniamy R064A OPT ani żadnego wcześniejszego wyniku. Błąd powoduje STOP i oddzielny ZIP diagnostyczny, bez próby ponowienia w tej samej gałęzi.
