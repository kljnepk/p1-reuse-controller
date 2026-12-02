# P1 C6Q R001 — jeden kontroler źródłowy, realna rodzina wielu H

C6Q dziedziczy wszystkie **343** pliki kodu z natywnego, bajtowo przypiętego C6P (P.457011 AS_FILED 1(a–i)). Dodaje do **tego samego kontrolera** żywy wariant zastrzeżeń 11 i 12: publikację dwóch hipotez po fizycznych podzbiorach Δ, klasy potomne wymagające zgody obu H co do konkretnego zapisanego Ychild, fizyczny fallback w punkcie sporu oraz naprawę rewizji na podstawie płatnego wyniku.

Od początku fizycznie wykonuje E1/Y1 i trwały efekt wykorzystania starego Y1 dla E2 w izolowanym odbiorcy przed uzyskaniem Y2. Następnie ta sama instancja kontrolera wznawia próby E1 z legalnych checkpointów i wykonuje siedem niepustych podzbiorów Δ. Hipotezy po tym cyklu pozostają **dwie**: `g.credit-s.locked >= 28` i `s.locked <= 0`.

Kontroler publikuje rewizję 2 z dwiema H. W obrębie dwóch **niepustych, fizycznie certyfikowanych** klas dopuszcza nowe Ychild tylko jeśli wszystkie H przewidują przypisaną, konkretną etykietę. Dwa rzeczywiste skutki odbiorcy i późniejsze płatne kontrole potwierdzają reuse. Nie rozstrzyga sztucznie sporu przed użyciem. Żądanie z konfliktującymi prognozami korzysta z fizycznego origin. Ta fizyczna odpowiedź stanowi podstawę rewizji 3, a wcześniejsze certyfikaty rev2 są odwoływane przed publikacją rev3. Dwa nowe Ychild i płatny fallback poza klasami domykają próbę.

**C6Q nie jest pełnym P1.** Nie obejmuje w tym jednym przebiegu rzeczywistego anulowania nierozliczonego wydania rev2 (w chwili wymiany brak było takich wydań), pustego H po nowej rewizji, ani wszystkich negatywnych wariantów kontekstu/wersji checkpointu. Ścieżki te istnieją w historycznym kodzie i mają osobne dowody, lecz wymagają wspólnej kwalifikacji. Certyfikator zna ograniczony, zaufany kontrakt JOIN; generator H nie otrzymuje polityki. Brak wielohostowej atestacji, prywatnego heldout i dowodu wyłącznej przewagi.

Wszystkie istniejące wyniki i źródła C6P pozostają nietknięte. C6Q instaluje się w osobnej gałęzi add-only, odmawia nadpisania i zachowuje STOP z logami przy niepowodzeniu.
