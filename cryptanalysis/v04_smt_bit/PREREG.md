# PLAQUE-256 v0.4.0 (V04_Y2): SAT/SMT-bittitason differentiaalianalyysi, esirekisteröinti

Kohde: lukittu V04_Y2 (SPEC.md luku 2, `ref/plaque256_ref.py`) ja
reititys `g2_best`. Tiedostoihin `src/`, `paper/`, `CRYPTANALYSIS.md` ja
`README.md` ei kosketa. Tämä tiedosto ja harnessit committoidaan ennen
täysiä ajoja. Tulokset tulkitaan vain näillä säännöillä, eivätkä ne ole
turvallisuustodiste.

## 0. Ratkaisijat, ympäristö ja yhteiset säännöt

- **Valmiina ei ollut yhtään ratkaisijaa**: Bitwuzla, Boolector, Z3, Kissat,
  CaDiCaL, CryptoMiniSat, Yices, STP ja PySAT puuttuivat. Asensin oman
  virtuaaliympäristön `~/.venvs/plaque-smt` (Python 3.14), en repositorion
  `.venv`:iin. Paketit: `z3-solver` (Z3 5.5.0), `python-sat` (PySAT 1.9.dev27,
  CaDiCaL 1.9.5 ja Kissat 4.0.4) sekä `bitwuzla` (Bitwuzla 0.11.1). Versiot
  tallentuvat tiedostoon `logs/versions.txt`.
- **Aikarajat** ovat kovia. PySAT:n `interrupt` ei pysäytä CaDiCaL 1.9.5:tä,
  eikä Kissatille ole toteutettu keskeytystä (todettu kehitysajossa). Siksi
  jokainen SAT-kysely ajetaan omassa fork-lapsiprosessissa, joka tapetaan
  aikarajalla (`runner.py`). Kysely ratkaistaan aina alusta. Bitwuzlan
  aikaraja on `TIME_LIMIT_PER`, ja tulos UNKNOWN kirjataan TIMEOUTiksi.
- **Siemen** on `0x20261226`. Pythonissa ja C:ssä käytetään samaa
  laskuripohjaista SplitMix64:ää (`v04bit.rnd`, `common.h`).
  Virtatunnisteet on kirjattu harnessien otsakkeisiin.
- **Tulosten kolme luokkaa**: SAT, UNSAT ja TIMEOUT. "Alaraja" tarkoittaa
  vain UNSAT-todistettua rajaa. TIMEOUT ei koskaan ole todiste.

## 1. Mallit ja niiden verifiointi (ennen hakuja)

`v04bit.py` sisältää neljä mallia:
1. **Konkreettinen jälki** sisältää kaikki välitilat ja indeksit. Siitä on
   myös kiinteärotaatioversio.
2. **Eksakti Bitwuzla-BV-malli**: datariippuvat rotaatiot ovat muotoa
   `BV_ROR(x, ((x ^ rc)·PHI) >> 27)`, ja i1 lasketaan arvosta (d + c + rc).
3. **Eksakti bittitason CNF (`BB`)**: ripple-carry-summaimet, PHI-kertolasku
   siirrettyjen kopioiden summana ja 5-tasoinen barrel shifter.
4. **XOR-ero-CNF (`DiffCNF`)**. Rivi purkautuu 10 modulaariseen
   yhteenlaskuun, joista 7 on kahden muuttujan ja 3 vakion k summia. Lisäksi
   rev32 ja XOR ovat eksakteja. Kahden muuttujan summat mallinnetaan
   Lipmaa–Moriai-xdp+:lla: eksakti mahdollisuusehto ja paino
   HW(¬eq(α, β, γ)) biteillä 0..30. Vakion k summat käyttävät samoja yhtälöitä
   arvolla β = 0, eli **k:ta kohdellaan satunnaisena sanana** (Markov- eli
   avainkeskiarvo-oletus). Kiinteällä vakiolla todellinen siirtymä voi olla
   todennäköisempi tai epätodennäköisempi.

   Rotaatiotilat:
   - `fixed`: annettu määrä;
   - `free`: ratkaisija valitsee määrän (one-hot, kustannus 0);
   - `relaxed`: luotettava relaksaatio. Jos indeksin lähde-ero on 0 (Δu,
     Δa′ tai Δc′), indeksi on sama ja määrä vapaa. Muuten lähtöero on
     rajoittamaton.

**Verifiointisääntö** (`verify_models.py`, `logs/V_models.txt`): kaikkien
osien on oltava OK. Muuten hakuja ei ajeta.
- **V1:** konkreettinen jälki == `ref.permute`. 100 tilaa × R = 1..4,
  q1 ⊕ q2 = 0 kaikilla 16 sanalla. Lisäksi kiinteärotaatioversio jäljen omilla
  indekseillä antaa saman tuloksen.
- **V2:** Bitwuzla-malli kiinnitetyillä syötteillä == `ref.permute`
  (100 × R = 1..4), ja rivi (r = 0, j = 0..3) 100 tilalla.
- **V2b:** sama `BB`-CNF:lle CaDiCaLilla, rivitestissä myös kolme indeksiä.
- **V3a:** yhden summan LM-CNF n = 32:lla == LM-kaava 3 000 kolmikolla
  (mahdollisuus ja paino). **V3b:** LM-kaava == brute-force-xdp+ tyhjentävästi
  sanakoolla 5.
- **V4:** CNF hyväksyy todelliset parit, R = 1..4, 100 paria / R, D:ssä
  1–4 bittiä.
  - (a) `fixed`-CNF hyväksyy kiinteärotaatioparit;
  - (b) `relaxed`-CNF hyväksyy oikeat V04_Y2-parit;
  - lisäksi mallin lähtöero on sama kuin jäljen tai ref:in q1 ⊕ q2.
- **V5:** `free`-CNF hyväksyy samat parit.
- **D2b:n C-harness:** `check_ref.py` (permutaatio ja käänteispermutaatio
  R = 1..12 ref:iä vastaan) ja käynnistyksessä itsetarkistus
  (kiinteärotaatioversio oikeilla indekseillä == perm, 1 000 tilaa).

## 2. Testi D1: eksakti yhden rivin malli

Rivit ovat r = 0, j = 0..3. Pari on (x, x ⊕ D), missä D ≠ 0 (128 bittiä).
Minimoidaan HW(D) + HW(Δ lähtö).
- **`fixed`:** kaikki kolme datariippuvaa indeksiä (i1, i2, i3) ovat
  samat x:lle ja x ⊕ D:lle. Rivillä on kolme datariippuvaa rotaatiota eikä
  kahta, kuten tehtävänannossa lukee.
- **`any`:** ei indeksiehtoa. Positiivinen kontrolli: min_any ≤ min_fixed.
- **Ratkaisija:** `BB`-CNF ja totalisaattori 256 erobitin yli,
  CaDiCaL 1.9.5. Kysely saa 120 s, työ 1 500 s.
- **Haku:**
  1. Nousevasti w = 1, 2, …, kunnes tulee ensimmäinen SAT (eksakti) tai
     TIMEOUT.
  2. Sen jälkeen yläraja (w ≤ 40) ja bisektio. UNSAT nostaa todistettua
     alarajaa, TIMEOUT ei.
- **Verifiointisääntö:** jokainen todistaja tarkistetaan `ref.permute`:lla
  (R = 1, rivi j satunnaisessa tilassa, muut rivit yhtä suuret) ja uudelleen
  lasketuilla indekseillä. Yksikin virhe tarkoittaa mallivirhettä, ja D1
  hylätään. Eksaktin minimin UNSAT arvolla w_min − 1 todistetaan uudelleen
  Kissatilla (300 s) sekä CNF:stä riippumatta Bitwuzlalla ja Z3:lla
  (kumpikin 300 s). Lopuksi listataan enintään 7 muuta D:tä samalla painolla.

## 3. Testi D2: ARX-polkujen painorajat (Lipmaa–Moriai)

### D2a: optimistinen malli

Malli on `DiffCNF`, joka kattaa koko 512-bittisen tilan R = 1..5:lle.
Indeksien säilyminen ei maksa mitään.
- **`fixed`:** rotaatiomäärät ovat yhden viitetilan indeksit
  (virta 0x4432 << 48) P_5:n askelilla 0..R−1. R kierroksen malli on siis
  R+1 kierroksen mallin etuliite.
- **`free`:** ratkaisija valitsee kaikki määrät.

Tavoite on pienin kokonaispaino w, kun syöte-ero ≠ 0. Haku etenee
nousevasti w = 0, 1, … ensimmäiseen SAT:iin tai TIMEOUTiin, ja sen jälkeen
tulevat yläraja (w ≤ 160) ja bisektio kuten D1:ssä. Aikarajat:

| R | kysely | työ |
|--:|--:|--:|
| 1..4 | 120 s | 1 800 s |
| 5 | 300 s | 1 800 s |

Eksaktin minimin UNSAT arvolla w_min − 1 tarkistetaan uudelleen Kissatilla
(2 × kyselyraja). Raportoidaan joko eksakti w_min tai väli
[todistettu alaraja, paras löydetty] sekä paras polku (syöte-, väli- ja
lähtöerot ja rotaatiomäärät).

### D2b: todellinen V04_Y2

Mitataan D2a:n parhaat polut R = 2, 3, 4 kummallakin tilalla (polku
mukaan, jos sellainen löytyi). Kullekin polulle otetaan N = 2^24 paria
oikealla V04_Y2:lla (C + OpenMP) ja lasketaan:
- `real`: P_R(x) ⊕ P_R(x ⊕ din) = dout;
- `fixrot`: sama polun rotaatiomäärillä kiinteärotaatioversiossa, joka on
  LM-mallin positiivinen kontrolli;
- `ideq`: osuus pareista, joilla kaikki 12R indeksiä ovat samat.

Säännöt:
- **Liputus:** `real` ≥ 16 osumaa (p ≳ 2^-20) R ≥ 3:lla.
- **Mallivaroitus:** w ≤ 16, mutta `fixrot` = 0 osumaa.

## 4. Testi D3: kohdennettu bittitason mahdoton differentiaali

**Valinta** (deterministinen, `d3_id.py`, osan 1 lokista
`v04_round56/logs/model_spec.txt.xz`):
- pool_R koostuu yhden sanan M- tai L-eroista (0x80000000 / 0x00000001)
  yhden sanan M- tai L-eroon, jotka eivät ole sanatason mahdottomia R:llä.
- **Poikkeama tehtävänannosta:** pool_3 on tyhjä. Kaikki 1 024 paria ja myös
  kaikki M/L → N -yhden sanan parit ovat jo sanatason mahdottomia R = 3:lla.
  Tämä tarkistettiin ennen esirekisteröintiä, joten R = 3:lla ei ole kohteita.
  pool_4:ssä on 304 paria ja pool_5:ssä 784.
- Jokaisesta 8 ryhmästä (syöterivi × syötetyyppi) otetaan
  `random.Random(0x20261226)`:lla R = 4:lle 2 paria (16 kohdetta) ja
  R = 5:lle 1 pari (8 kohdetta, laajennus).

**Kontrollit:**
- Positiivinen: sanatason mahdottomat parit R = 3, 4, 5, 5. Odotus on UNSAT
  `relaxed`-mallissa. Jos tulos ei ole UNSAT, se kirjataan mallin
  heikkoudeksi, ei virheeksi.
- Negatiivinen: kaksi oikeaa R = 3 -paria havaitulla lähtöerolla. Tuloksen on
  oltava SAT. Muu tulos tarkoittaa luotettavuusvirhettä, ja D3 hylätään.

**Kyselyt** (60 s kukin, 8 rinnakkain):
- `relaxed`: CaDiCaL. Kohteen UNSAT todistetaan uudelleen Kissatilla (120 s).
  Kissatin vahvistama UNSAT on uusi bittitason mahdoton differentiaali
  tässä luotettavassa mallissa.
- `exact`: Bitwuzla koko V04_Y2:lla (kaksi kopiota). SAT-todistaja
  tarkistetaan ref:llä.

## 5. Kokonaisaika ja ajo

Ajojärjestys on `run_all.sh verify → D1D2 → D3 → D2b → sums`. D1 (8 työtä)
ja D2a (10 työtä) ajetaan rinnakkain. Arvioitu seinäkelloaika on noin
35–45 min.

## 6. Kehitysajot ennen committia (avoimuus)

- **API- ja keskeytystestit:** PHP(10) CaDiCaLilla, Kissatilla ja
  Glucosella; CaDiCaLin keskeytys ei toiminut.
- **`verify_models.py`** ajettiin kokonaan: kaikki osat OK, 0 virhettä.
- **D1, rivi j = 0, `fixed`:**
  - Bitwuzla: w ≤ 40 → TIMEOUT 120 s:ssa ja w ≤ 80 → SAT 58 s:ssa. Tästä syystä
    vaihdoin D1:n ratkaisijaksi `BB`-CNF:n.
  - `BB`-CNF: w ≤ 4 → SAT (40–64 s). Todistajassa oli ΔC = ΔD = 0x40000000,
    lähtö Δb′ = 0x40 ja Δd′ = 0x40000000, eli paino 4, ref-verifioitu.
  - w ≤ 1, 2, 3 → TIMEOUT 60 s:ssa. Tämä paino 4 on siis jo nähty yläraja.
- **D2a:** R = 1 (`free` ja `fixed`) w ≤ 0 → SAT, ja R = 2 `fixed` w ≤ 0 ja
  w ≤ 4 → UNSAT. Väli- ja lähtöeroja ei katsottu.
- **D3:** vain valinta ja poolikoot (yllä). Yhtään kyselyä ei ajettu.
