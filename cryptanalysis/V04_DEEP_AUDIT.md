# PLAQUE-256 v0.4.0 (V04_Y2): syvä nelilukuinen jatkopatteri

Tämä raportti koskee lukittua v0.4.0-permutaatiota (V04_Y2,
`ref/plaque256_ref.py`) ja sen AEAD-moodia haarassa `v0.4-dev`. Koodi on
hakemistossa `cryptanalysis/v04_deep/`. `CRYPTANALYSIS.md`:hen,
`paper/`-hakemistoon ja `src/`-tiedostoihin ei ole koskettu. Tulokset ovat
tilastollisia testejä ja mittauksia annetuilla otoskooilla. **Ne eivät ole
turvallisuustodiste eivätkä osoita turvamarginaalia.**

## 0. Esirekisteröinti (committoitu ennen täysimittaisia ajoja)

Luku 0, harnessit ja ajuri committoidaan ennen täysimittaisia ajoja.
Tuloksia tulkitaan vain tämän luvun säännöillä; kaikki muu merkitään
jälkikäteiseksi.

### 0.1 Yhteiset määritelmät

- **Siemen** `0x20261224`. Jokainen satunnainen sana on
  `mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN)` (laskuripohjainen
  SplitMix64, ei riipu säiemäärästä; laskurit summataan, joten tulos on
  sama millä tahansa säiemäärällä). Virtatunnisteet on kirjattu kunkin
  harnessin otsakekommenttiin.
- **R-kierroksen permutaatio** on `ref.permute(block, R)` (kierrokset
  r = R−1 .. 0). Käänteispermutaatio `perm_inv` (boomerang) kääntää rivin
  ja reitityksen; se tarkistetaan ehdolla `perm_inv(perm(x)) == x`
  3 104 lohkolla (R = 1..12).
- **AEAD** `seal_b()` on `ref._packet` (salaus) tavu tavulta, R kierrosta
  jokaisessa stepissä ja 8-tavuinen magic. (8, `PLQ4-n08`) on profiili
  normal ja (12, `PLQ4-x12`) profiili extra_safe.
- **Yhtäpitävyys:** `check_ref.py` ajaa jokaisen binäärin `--dump`-tilan ja
  vertaa bittitarkasti referenssiin:
  - 32 permutaatiovektoria (R = 1..8);
  - 60 täyttä monilohkoista sealia (CT ja tagi), pituudet
    (|AD|, |PT|) ∈ {(0,0), (1,0), (0,1), (31,33), (32,32), (64,96),
    (128,128), (100,200), (127,129), (255,1)}, kun (R, magic) on
    (3, n08), (4, n08), (5, n08), (8, n08), (8, x12) tai (12, x12).
    Viimeinen verrataan myös suoraan `ref.seal(..., "extra_safe")`:iin ja
    (8, n08) `ref.seal`:iin ilman muutoksia;
  - `symm`-binäärille PractRand-virran 16 ensimmäistä lohkoa R = 4:llä ja
    R = 8:lla.

  Tulos ennen committia (`logs/check_ref.txt`): kaikki neljä binääriä OK,
  0 virhettä. Lisäksi `v04d_symm stream 4` tuottaa saman 4 MiB:n alun
  (sha256 `aefbbc13…c2653a`) kuin `v04_redteam stream V04_Y2 4`, jolla
  CRYPTANALYSIS.md:n luvun 9.3 16 GiB:n ajo tehtiin.
- **Build:** gcc 13.3.0, `-O3 -march=native -fopenmp`,
  `OMP_NUM_THREADS=12`, `nice -n 10`. Ajuri:
  `bash cryptanalysis/v04_deep/run_all.sh build | main | practrand`.
  Lokit: `cryptanalysis/v04_deep/logs/`. Kynnykset tulostaa
  `<binääri> thresholds` (`logs/thresholds.txt`).
- **Bonferroni:** α = 0,01 jokaista alla nimettyä perhettä kohden.
  z = (2c − N)/√N (bitti 1 c kertaa N:stä, nolla-hypoteesi p = 1/2),
  kaksisuuntainen kynnys z, jolla m · erfc(z/√2) = 0,01. Harvinaisten
  tapahtumien kynnys on pienin k, jolla m · P(X ≥ k) ≤ 0,01
  (Poisson tai binomi).
- **Kontrollit** eivät kuulu perheisiin. Niiden tulos raportoidaan, mutta se
  ei vaikuta testattujen kierrosten tulkintaan.

### 0.2 Testi 1: kohdennettu (0, 0, M, M)-ketjutus ja boomerang (`chain.c`)

Lähtökohta on V04_TARGETED_1H.md:n testi 2: rivin syöte-ero
Δc = Δd = M = 0x80000000 antaa c′:n kumoutumisen todennäköisyydellä 2^-6.

- **Syöte-erot (10):** rivit j = 0..3 yksinään (sanat 4j+2 ja 4j+3 = M) ja
  kaikki 6 rivikaksikkoa (01, 02, 03, 12, 13, 23).
- **(a) Nollasanat** ja **(b) bittivinoumat:** R = 2 (kontrolli), 3, 4, 5, 6,
  N = 2^23 paria / ero, satunnainen x ja x ⊕ D.
  - (a) Lähtöerosanan Δw = 0 lukumäärä jokaiselle 16 sanalle. Perhe
    10 × 4 × 16 = 640 solua (R = 3..6), nolla-odotus λ = N · 2^-32
    = 0,00195; liputus, jos lukumäärä ≥ **2**.
  - (b) Kaikki 512 lähtöerobittiä. Perhe 10 × 4 × 512 = 20 480;
    liputus, jos \|z\| > **5,031**.
- **(c) Boomerang:** y1 = P(x1), y2 = P(x1 ⊕ α), x3 = P⁻¹(y1 ⊕ δ),
  x4 = P⁻¹(y2 ⊕ δ), r = x3 ⊕ x4 ⊕ α. α ja δ käyvät läpi kaikki 10 eroa
  (100 konfiguraatiota), N = 2^23 kvartettia / konfiguraatio, testatut
  R = 4, 5, 6 (R = 2 ja 3 kontrolleja).
  - Täysi paluu r = 0: liputus, jos ≥ 1 (nolla-odotus 2^-512 / kvartetti).
  - Sanapaluu r_w = 0: perhe 100 × 3 × 16 = 4 800, liputus, jos ≥ **2**.
  - r:n 512 bittiä: perhe 100 × 3 × 512 = 153 600, liputus, jos
    \|z\| > **5,404**.
- **Kontrollin odotus:** R = 2:lla ketjutuksessa näkyy rakenne
  (Pr = 1 -bittejä ja nollasanoja). Boomerang-kontrollit R = 2, 3
  raportoidaan ilman ennakko-odotusta.

### 0.3 Testi 2: rivilinjatut kuutiot ja empiirinen algebrallinen aste (`cube.c`)

- **Kuutiot, d = 24:** kaikki 24 muuttujaa ovat samalla rivillä j.
  Rakenne s = 0..15 määrää rivin j = s/4, asettelun (12 bittiä c_j:ssä +
  12 bittiä d_j:ssä tai 12 bittiä a_j:ssä + 12 bittiä b_j:ssä) ja
  bittipaikat (20..31 tai 0..11). Jokaisessa rakenteessa on 8 satunnaista
  vakiotilaa. Kierrokset R = 2 (kontrolli), 3, 4, 5. Kuutiosumma on P_R:n
  XOR 2^24 pisteen yli, eli 512 superpolynomiarvoa / vakio.
  - C = niiden 512 lähtöbitin määrä, joiden kuutiosumma on sama kaikilla
    8 vakiolla (nolla-jakauma Bin(512, 2^-7), odotus 4). Perhe
    16 rakennetta × 3 kierrosta = 48; liputus, jos C ≥ **14**.
  - 4 096 summabitin tasapaino: liputus, jos \|z\| > **3,709** (sama perhe).
  - Myös jokaisella vakiolla nollaksi summautuvat bitit raportoidaan.
- **ANF-aste:** d = 1..16 aktiivista bittiä rivillä j = 0..3; bitti i on
  sanassa 4j + (i mod 4), paikassa i/4 ("lo") tai 5 + 8·(i/4) ("spread").
  Jokaisessa on 4 satunnaista vakiota, joten (R, d) -soluun tulee
  32 rakennetta × 512 lähtöbittiä = 16 384 astetta. Aste lasketaan
  tarkasti Möbius-muunnoksella: suurin \|u\|, jonka ANF-kerroin on 1
  (−1 = nollafunktio). Kierrokset R = 1, 2 (kontrollit), 3, 4.
  - Jokaisesta (R, d):stä raportoidaan pienin, suurin ja keskimääräinen
    aste sekä täyden asteen (= d) osuus.
  - Liputus: astetta ≤ d − 2 olevia (bitti, rakenne) -pareja on ≥ k
    (satunnaisfunktiolle p = 2^-(d+1)). Perhe 16 × 2 = 32 (R = 3, 4).
    k = 4287, 2195, 1133, 591, 313, 169, 94, 54, 32, 20, 13, 9, 7, 5, 4, 3,
    kun d = 1..16.

### 0.4 Testi 3: täysi monilohkoinen AEAD (`aead.c`)

Kaikissa viesteissä on 128 tavun AD ja 128 tavun PT (4 + 4 lohkoa) ja
satunnaiset avain ja nonce. Testatut kierrokset ovat R = 4, 5 ja 8 (profiili
normal); R = 3 on supistettu vertailukohta. R = 1 ja 2 ajetaan
putken positiivisiksi kontrolleiksi. N = 2^18 paria / testi.

- **3a, yhden bitin ero:** jokainen 256 bitistä AD-lohkossa 0 ja
  PT-lohkossa 0 (512 testiä / R).
  - AD-erolle mitataan ΔCT0..ΔCT3 ∥ Δtagi (1 280 bittiä).
  - PT-erolle mitataan ΔCT1..ΔCT3 ∥ Δtagi (1 024 bittiä). ΔCT0 = ΔPT
    tarkistetaan jokaisesta parista, mutta sitä ei testata.
  - 64-bittiset ja täydet tagitörmäykset parin sisällä.
  - Perhe 3 × 256 × (1 280 + 1 024) = 1 769 472; liputus, jos
    \|z\| > **5,827** tai jos 64-bittisiä törmäyksiä on yksikin.
- **3b, nonce-väärinkäyttö:** 32 bittipaikkaa p_k = 8k + (k mod 8)
  PT-lohkossa 0 (yksi bitti jokaisesta tavusta). Jokaisessa testissä sama
  (K, N, AD) toistuu kaikissa N parissa (PT, PT ⊕ e_p), ja PT on joka parissa
  uusi.
  - Mitataan ΔCT1..ΔCT3 ∥ Δtagi (1 024 bittiä) ja ensimmäisen viestin
    CT1..CT3 ∥ tagi (1 024 bittiä) sekä 64-bittiset törmäykset kaikkien
    2N tagin kesken.
  - Odotettu avainvirran uudelleenkäyttö (CT0 ⊕ PT0 vakio, ΔCT0 = ΔPT)
    lasketaan, mutta sitä ei liputeta: se on duplex-rakenteen ominaisuus,
    ei poikkeama.
  - Perhe 3 × 32 × 2 048 = 196 608; liputus, jos \|z\| > **5,448** tai jos
    64-bittisiä törmäyksiä on yksikin.
- **3c, domain-erotus** (sama avain ja nonce, tagit A ja B):
  - `adpt`: AD = X, PT = "" vs. AD = "", PT = X (\|X\| = 128).
  - `swap`: (AD, PT) = (X, Y) vs. (Y, X).
  - `magic`: `PLQ4-n08` vs. `PLQ4-x12`, molemmissa R kierrosta.
  - `profiles` (vain R = 8): normal (8, n08) vs. extra_safe (12, x12).

  Mitataan kaikki 256 × 256 bittiparin (A_i ⊕ B_j) z-arvot (diagonaali on
  Δtagi), A:n ja B:n 512 tagibitin tasapaino sekä `swap`-, `magic`- ja
  `profiles`-testeissä avainvirtojen erotus (CT ⊕ PT)_A ⊕ (CT ⊕ PT)_B
  (1 024 bittiä). Lisäksi 64-bittiset törmäykset A = B. Perhe on 667 648
  z-testiä (R = 4, 5: kolme testiä, R = 8: neljä); liputus, jos
  \|z\| > **5,662** tai jos 64-bittisiä törmäyksiä on yksikin.
  Kontrollikierroksilla (R < 4) ajetaan lisäksi `self` (A = B), jonka
  diagonaalin ja avainvirtabittien pitää liputtua (putken tarkistus).
- **Kontrollin odotus:** PT-erot liputtuvat R = 1:llä ja 2:lla. AD-erolla ja
  domain-testeillä ei ole luonnollista supistettua positiivista kontrollia,
  koska syöte kulkee vähintään neljän stepin (≥ 4R kierrosta) läpi ennen
  ensimmäistä lähtöä; niiden putken tarkistus on `self`. R = 3:lle ei ole
  ennakko-odotusta.

### 0.5 Testi 4: rivisymmetria, invariantit alitilat ja PractRand (`symm.c`)

- **Symmetriset alkutilat** (rivi 0 = rivi 1 = rivi 2 = rivi 3): nollatila,
  kaikki ykköset ja 1 024 satunnaista symmetristä tilaa (1 026 kpl).
- **4a, symmetrian rikkoutuminen:** jokaiseen alkutilaan sovelletaan P_R:ää
  kerran, R = 1..4. Lähtötilan 6 rivipariin lasketaan Hamming-etäisyys
  (nolla-jakauma Bin(128, 1/2)). Perhe 4 × 1 026 × 6 = 24 624; liputus,
  jos HD ≤ **35** tai HD ≥ **93**. Myös yhtä suuret riviparit ja
  symmetriset lähdöt lasketaan.
- **Kiintopisteet ja lyhyet syklit:** x ← P_R(x) iteroidaan jokaisesta
  alkutilasta L = 2^20 kertaa, kun R = 1, 2, 3, 4 ja 8. Liputetaan paluu
  alkutilaan (syklin pituus ≤ L; kiintopiste on pituus 1), jokainen
  iteraatti, joka on taas symmetrinen, ja jokainen iteraatti, jossa kaksi
  riviä on yhtä suuria. Nolla-todennäköisyydet ovat noin L · 2^-512,
  L · 2^-384 ja 6 L · 2^-128 alkutilaa kohden.
- **4b, PractRand 64 GiB, R = 4:** virta on sama kuin CRYPTANALYSIS.md:n
  luvussa 9.3 (`perm`-moodi: lohko P_4(w), w[i] = 0x9e3779b9·(i+1) +
  0x1234567, 64-bittinen laskuri sanoissa w0, w1). Virta on
  deterministinen eikä käytä siementä; tämä on tarkoituksellista, jotta
  ensimmäiset 16 GiB toistavat aiemman ajon ja ajo on sen 4× syvennys.

  ```sh
  v04d_symm stream 4 77309411328 | RNG_test stdin64 -multithreaded -tlmin 256MB -tlmax 64GB
  ```

  PractRand 0.96, core-testijoukko, standard folding. `-multithreaded`
  muuttaa vain ajoaikaa, ei testejä. Tulos on PractRandin oma luokitus
  jokaisella raporttipituudella (256 MiB .. 64 GiB). "FAIL" tai
  "VERY SUSPICIOUS" luetaan poikkeamaksi; "unusual" ja
  "mildly suspicious" raportoidaan mutta eivät ole poikkeamia, koska
  PractRand ei korjaa satojen testien monivertailua.

### 0.6 Kehitysajot ennen committia (avoimuus)

Harnessien savutestit tehtiin ennen tätä committia:

- `cube anf 3` ajettiin kerran täysimittaisena. Ajo on deterministinen, joten
  virallinen ajo toistaa sen. Tulos: 0 liputettua (R, d) -solua.
- `chain boom 4 14` ajoi saman virran 2^14 ensimmäistä kvartettia
  (0 liputusta, max \|z\| 4,22).
- Kontrollikierrokset: `chain chain 2 16`, `aead diff/misuse/domain`
  R = 1, 2, 3 otoksella N = 2^12 (domain R = 3: 2^14), `symm cycle 1 12`.

Savutestien jälkeen kynnyksiä ja testattuja kierroksia ei muutettu.
Lisäyksiä tehtiin kolme: AEAD-testin putkikontrollit R = 1 ja 2 (savutesti
näytti, ettei R = 3 laukaise yksittäisbittitestejä), `self`-tarkistus ja
boomerangin kaikkien konfiguraatioiden tulostus lokiin.

Luvut 1–4 lisättiin ajojen jälkeen erillisessä commitissa; luku 0 on
ennallaan.

## 1. Tulokset

Ajot tehtiin commitista `db811dc` (`logs/commit.txt`). Ennen ajoja
`check_ref.py` oli OK kaikille neljälle binäärille. Testit 1–3 ja 4a ajettiin
12 säikeellä samaan aikaan PractRandin kanssa. Kone oli samaan aikaan muussa
käytössä (kuormitus noin 18), mikä vaikuttaa vain ajoaikoihin.

### 1.1 Yhteenveto

| Testi | Kontrolli | Testatut kierrokset |
|---|---|---|
| 1a/b ketjutus, 10 eroa | R = 2: Pr = 1 -bittejä 160 / ero (yhden rivin erot), nollasanoja noin 2^-6 | R = 3..6: 0 liputusta; nollasanoja 0; max \|z\| 3,64 / 4,12 / 3,79 / 3,83 |
| 1c boomerang, 100 konf. | R = 2: 996 liputettua sanaa; R = 3: 3 nollasanaa (odotus 3,1), 0 liputusta | R = 4..6: 0 liputusta; täysiä paluita 0; nollasanoja 4 / 1 / 3 (odotus 3,1); max \|z\| 4,17 / 4,31 / 4,63 |
| 2 kuutiot d = 24 | R = 2: 16 / 16 rakennetta liputettu (C = 33..201) | R = 3..5: 0 / 48; C ≤ 8 / 7 / 10 (raja 14) |
| 2 ANF-aste | R = 1, 2: matala aste (liputtuu) | R = 3, 4: 0 / 32 solua; jakauma kuin satunnaisfunktiolla |
| 3a yhden bitin ero | R = 1, 2: PT-erot liputtuvat (61 621 ja 8 180 bittiä) | **1 liputus** (R = 5, PT0 bitti 132 → CT1 bitti 41, z = 6,39); R = 4 ja 8: 0. Jälkikäteinen varmistus: ei toistu (luku 2) |
| 3b nonce-väärinkäyttö | R = 1, 2: liputtuvat | R = 4, 5, 8: 0 liputusta, 0 tagitörmäystä |
| 3c domain-erotus | `self` liputtuu R = 1..3 | R = 4, 5, 8: 0 liputusta, 0 tagitörmäystä |
| 4a symmetria ja syklit | (kaikki kierrokset testattuja) | 0 / 24 624 rivietäisyyttä liputettu; 0 paluuta, 0 symmetristä iteraattia |
| 4b PractRand 64 GiB, R = 4 | – | ei poikkeamia millään pituudella 256 MiB .. 64 GiB |

Esirekisteröidyillä säännöillä testattujen kierrosten **ainoa liputus** on
testin 3a yksi solu R = 5:llä. Koko 3a-perheen virheellisen liputuksen
todennäköisyys on enintään 0,01, eikä R = 4 näytä mitään samassa
solussa. Varmistusta ei esirekisteröity testille 3, joten luvun 2
varmistusajo on jälkikäteinen.

### 1.2 Testi 1: (0, 0, M, M)-ketjutus ja boomerang

- **R = 2 (kontrolli).** Yhden rivin erot r0..r3 antavat viidessä
  16 lähtösanasta Δw = 0 aina (8 388 608 / 8 388 608), koska ero ei
  ehdi niihin kahdessa kierroksessa. Neljässä muussa sanassa Δw = 0
  noin 131 000 kertaa (≈ 2^-6,0), eli
  V04_TARGETED_1H.md:n c′-kumoutuminen näkyy suoraan. Lisäksi 160 bittiä on
  Pr = 1 ja 288 ylittää rajan. Kahden rivin erot 02 ja 13 antavat
  myös nollasanoja ja 64 Pr = 1 -bittiä. Erot 01, 03, 12 ja 23 antavat
  64 vinoa bittiä (\|z\| ≈ 67) yhdessä sanassa mutta ei nollasanoja
  (23: kaksi).
- **R = 3..6.** Kaikilla 10 erolla ja 16 sanalla nollasanoja on 0, eikä
  yksikään bitti ylitä rajaa 5,031. Suurimmat \|z\|-arvot ovat 3,644 (R = 3,
  ero r13), 4,116 (R = 4, r02), 3,792 (R = 5, r02) ja 3,830 (R = 6, r13).
  Ketju katkeaa siis jo kolmannella kierroksella: 2^-6-kumoutuminen ei
  jatku toiselle kierrokselle tällä otoksella näkyvästi.
- **Boomerang.** R = 2:lla 100 konfiguraatiosta saadaan 1,56 · 10^9
  sanapaluuta, 996 liputettua sanaa ja 4 813 Pr = 1 -paluubittiä.
  R = 3:lla (kontrolli) ja R = 4..6:lla sanapaluita on 3, 4, 1 ja 3, mikä
  vastaa nolla-odotusta 100 × 16 × 2^-9 ≈ 3,1. Mikään solu ei saavuta
  rajaa 2. Täysiä paluita ei ole yhtään, eikä yksikään bitti ylitä rajaa
  5,404. Suurimmat \|z\|-arvot ovat 4,547 (R = 3), 4,167, 4,307 ja 4,633.
  Lokit: `chain_R*.txt`, `boom_R*.txt`.

### 1.3 Testi 2: rivilinjatut kuutiot ja ANF-aste

- **Kuutiot.** R = 2:lla kaikki 16 rakennetta liputtuvat (C = 33..201,
  tasapainon \|z\| enintään 26,5; 2 251 bittiä summautuu nollaan kaikilla
  8 vakiolla). R = 3, 4, 5: C on 2..8, 0..7 ja 2..10 (raja 14), tasapainon
  \|z\| enintään 2,38, 1,91 ja 2,09, ja kaikilla vakioilla nollaksi
  summautuvia bittejä on yhteensä 34, 32 ja 31 (nolla-odotus
  16 × 512 × 2^-8 = 32). Liputettuja rakenteita 0 / 48.
- **ANF-aste** (pienin / suurin aste 512 lähtöbitin ja 32 rakenteen yli;
  "täysi" = aste d):

  | d | R = 1 | R = 2 | R = 3 | R = 4 |
  |--:|---|---|---|---|
  | 4 | −1 / 4, täysi 3,8 % | −1 / 4, 29 % | 1 / 4, 50,3 % | 1 / 4, 49,8 % |
  | 8 | −1 / 8, 3,6 % | −1 / 8, 29 % | 6 / 8, 49,0 % | 6 / 8, 49,6 % |
  | 12 | −1 / 12, 3,9 % | −1 / 12, 30 % | 10 / 12, 49,7 % | 10 / 12, 50,6 % |
  | 14 | −1 / 14, 4,0 % | −1 / 14, 29 % | 12 / 14, 49,7 % | 13 / 14, 49,9 % |
  | 15 | −1 / 15, 4,0 % | −1 / 15, 29 % | 14 / 15, 50,5 % | 13 / 15, 50,9 % |
  | 16 | −1 / 16, 4,7 % | −1 / 16, 30 % | 15 / 16, 49,7 % | 15 / 16, 49,8 % |

  Kaikki d = 1..16 ovat lokeissa `anf_R*.txt`. R = 1:llä ja 2:lla monet
  lähtöbitit eivät riipu aktiivisista biteistä lainkaan (aste −1 tai 0), ja
  astetta ≤ d − 2 on 4 100–15 100 / 16 384, joten jokainen solu liputtuisi.
  R = 3:lla ja 4:llä täyden asteen osuus on 49–51 % (satunnaisfunktio:
  50 %). Astetta ≤ d − 2 olevien määrä on nolla-odotuksen 16 384 · 2^-(d+1)
  tasolla (esim. d = 8: 41 ja 32, odotus 32; d = 12: 4 ja 1, odotus 2), eikä
  yksikään solu liputu. Pienin aste d = 16:lla on 15 molemmilla
  kierroksilla. Kun d ≤ 3, R = 3:lla ja 4:llä esiintyy myös nollafunktioita
  (aste −1); niiden määrä vastaa satunnaisodotusta 2^-(2^d) (d = 3:
  68 ja 77, odotus 64).

### 1.4 Testi 3: monilohkoinen AEAD

- **3a.** Kontrolleissa R = 1 ja 2 PT-erot liputtavat 61 621 ja 8 180
  bittiä, ja ΔCT1 seuraa ΔPT:tä täsmälleen (\|z\| = 512). AD-erot eivät
  liputu edes R = 1:llä, kuten luvussa 0.4 ennakoitiin (vähintään 4 steppiä
  ennen lähtöä). Testatut kierrokset:

  | R | AD0 max \|z\| | PT0 max \|z\| | yli 5,827 | 64-b tagitörmäykset |
  |--:|---|---|--:|--:|
  | 3 (kontr.) | 4,367 | 4,816 | 0 | 0 |
  | 4 | 4,566 | 4,836 | 0 | 0 |
  | 5 | 4,539 | **6,387** (PT0 bitti 132 → CT1 bitti 41) | **1** | 0 |
  | 8 | 5,059 | 4,641 | 0 | 0 |

  ΔCT0 = ΔPT pätee jokaisessa PT-parissa kaikilla kierroksilla. Saman
  syötebitin 132 suurin \|z\| on 3,414 R = 4:llä ja 3,824 R = 8:lla.
  Täysiä tagitörmäyksiä ei ole.
- **3b.** R = 4, 5, 8: max \|z\| 4,059 / 4,391 / 4,297 (raja 5,448), 0
  liputusta. 64-bittisiä tagitörmäyksiä ei ole pareissa eikä kaikkien
  2^19 tagin kesken. Odotettu avainvirran uudelleenkäyttö toteutuu
  jokaisessa parissa: CT0 ⊕ PT0 on vakio ja ΔCT0 = ΔPT (0 poikkeusta).
  Tämä on duplex-moodin ominaisuus samalla (K, N):llä, ei löydös.
  Kontrollit R = 1 ja 2 liputtavat 7 723 ja 1 008 solua.
- **3c.** R = 4, 5, 8: kaikkien 256 × 256 bittiparin suurin \|z\| on
  4,617 / 4,531 / 4,883, avainvirtaeron 3,957 / 3,273 / 3,781 ja
  tagibittien tasapainon enintään 3,883 (raja 5,662). Liputuksia ja
  64-bittisiä tagitörmäyksiä ei ole yhdessäkään testissä (`adpt`,
  `swap`, `magic`, `profiles`). `self`-tarkistus liputtuu R = 1..3:lla
  odotetusti (256 diagonaalia, 1 024 avainvirtabittiä, 262 144
  törmäystä). Tilastollista riippuvuutta tagien välillä ei havaittu
  tällä otoksella; havaintoraja on \|corr\| ≈ 5,7 / 512 ≈ 0,011.

### 1.5 Testi 4: symmetria, syklit ja PractRand

- **4a.** Rivien väliset Hamming-etäisyydet yhden P_R:n jälkeen:

  | R | min | max | keskiarvo | hajonta | yhtä suuret rivit | liputetut |
  |--:|--:|--:|--:|--:|--:|--:|
  | 1 | 43 | 85 | 63,89 | 5,667 | 0 | 0 |
  | 2 | 41 | 84 | 63,87 | 5,641 | 0 | 0 |
  | 3 | 41 | 85 | 64,13 | 5,626 | 0 | 0 |
  | 4 | 45 | 84 | 64,07 | 5,666 | 0 | 0 |

  Nolla-jakauma on keskiarvo 64 ja hajonta 5,657. Symmetria rikkoutuu siis
  jo yhdellä kierroksella: nollatilan riviparietäisyydet R = 1:llä ovat
  60, 60, 63, 66, 63, 73 ja ykköstilan 71, 63, 61, 58, 70, 64.
  Iteroinnissa (L = 2^20, R = 1, 2, 3, 4, 8, 1 026 alkutilaa) ei ollut
  yhtään paluuta alkutilaan, kiintopistettä, symmetristä iteraattia eikä
  iteraattia, jossa kaksi riviä olisi yhtä suuria. Lokit: `sym.txt`,
  `cycle_R*.txt`.
- **4b.** PractRand 0.96 (core, standard folding), R = 4: "no anomalies"
  jokaisella pituudella 256 MiB, 512 MiB, 1, 2, 4, 8, 16, 32 ja 64 GiB.
  Testejä oli 64 GiB:llä 308. Yhtään "unusual"-tason tai vakavampaa
  merkintää ei tullut. Ajoaika oli 582 s. RNG_test palautti 0, ja
  generaattori päättyi signaaliin 141 (SIGPIPE), mikä on odotettua, kun
  lukija lopettaa. Loki: `practrand_r4_64g.txt`.

## 2. Jälkikäteinen varmistus (ei esirekisteröity)

Testin 3a ainoa liputus (R = 5, PT0 bitti 132 → CT1 bitti 41, z = 6,387,
korrelaatio 0,0125) ajettiin uudelleen erillisellä harnessilla
`confirm_posthoc.c`. Mittaus on sama, mutta RNG-virta on riippumaton
(`CONF`) ja N = 2^24, eli 64-kertainen otos. Harnessi läpäisi
`check_ref.py`:n.

| R | z (CT1 bitti 41) | korrelaatio | max \|z\| 1 024 bitin yli |
|--:|--:|--:|--:|
| 4 | −0,845 | −0,00021 | 3,134 |
| 5 | +0,051 | +0,00001 | 3,762 |
| 6 | −1,167 | −0,00028 | 3,475 |

Jos korrelaatio 0,0125 olisi todellinen, z:n pitäisi olla noin 51.
Liputus ei siis toistu, ja se on tulkittavissa α = 0,01 -tason vääräksi
hälytykseksi. Rajaa 4,422 (Bonferroni 1 024 bitin yli) ei ylitä mikään
bitti. Tämä tulkinta on jälkikäteinen. Esirekisteröidyllä säännöllä
raportoidaan 1 liputus testissä 3a. Loki: `logs/confirm_posthoc.txt`.

## 3. Rajoitteet

- **Ei turvallisuustodiste.** Testit havaitsevat vain sen, mitä ne mittaavat
  annetulla otoksella. Havaintorajat ovat noin:
  - ketjutus: \|corr\| ≈ 5,0 / √(2^23) ≈ 1,7 · 10⁻³;
  - boomerang: noin 1,9 · 10⁻³ bittiä kohden ja sanapaluun
    todennäköisyys noin 2^-22;
  - AEAD: noin 1,1 · 10⁻².

  Rakenne, joka on näitä heikompi, jää näkymättä.
- **Erojen valinta.** Ketjutus ja boomerang käyttävät vain (0, 0, M, M)
  -eroja ja niiden rivikaksikkoja, eivät kolmen tai neljän rivin
  yhdistelmiä, muita bittipaikkoja tai eri ylä- ja alaeroja kuin näitä
  kymmentä. Boomerang mittaa vain täyden paluun, sanapaluut ja
  yksittäiset bitit.
- **Kuutiot.** Kuutiot kattavat 16 rakennetta ja 8 vakiota; superpolynomia
  ei rekonstruoitu, vaan testi on vakio-summa-testi. d = 24 on pieni
  verrattuna 512-bittiseen tilaan, eikä kuutioita valittu optimoimalla.
- **ANF.** Asteet koskevat vain 1–16 aktiivista bittiä yhden rivin
  sanoissa ja kahta bittiasettelua; ne ovat alarajoja kokonaisasteelle
  eivätkä kerro asteesta kaikkien 512 muuttujan suhteen.
- **AEAD.** Testit käyttävät 128 + 128 tavun viestejä, ja yhden bitin erot
  ovat vain lohkossa 0. Väärinkäyttötestissä on vain 32 bittipaikkaa ja
  32 kiinteää (K, N, AD) -kolmikkoa kierrosta kohden. Domain-testit
  mittaavat vain parittaiset bittikorrelaatiot ja 64-bittiset
  törmäykset, eivät monibittisiä relaatioita.
- **Symmetria.** Symmetrisen alitilan koko on 2^128; siitä testattiin
  1 026 pistettä. Syklit tarkistettiin vain pituuteen 2^20 asti eikä
  koko permutaation sykli­rakennetta. Puuttuva paluu ei todista, ettei
  lyhyitä syklejä ole, vaan sen, ettei niitä osunut tähän otokseen.
- **PractRand** on yleinen tilastollinen testijoukko eikä kryptoanalyysi.
  Virta on deterministinen ja laskuripohjainen; R = 4 on supistettu
  kierrosmäärä. Läpäisy ei kerro täyden permutaation turvallisuudesta.
- **Monivertailu.** α = 0,01 on perhekohtainen. Perheitä on kymmenen
  (ketjun nollasanat ja bitit, boomerangin nollasanat ja bitit, kuutiot,
  ANF, 3a, 3b, 3c, 4a), joten yhden väärän hälytyksen todennäköisyys
  koko patterissa on noin 0,1. Yksi liputus (3a) on tämän rajoissa.
- **Ajoaika.** Pyydetyillä otoksilla testit 1–3 ja 4a vievät noin 15
  minuuttia ja PractRand 64 GiB noin 10 minuuttia 12–16 säikeellä.
  Otoksia ei suurennettu jälkikäteen (paitsi luvun 2 varmistus).
- **Ympäristö.** WSL2:n kello tuotti yhteen `.time`-tiedostoon
  (`aead_domain_R5.time`) negatiivisen ajan (−1,41 s). Tulokseen tällä ei
  ole vaikutusta, koska laskurit eivät riipu ajasta.

## 4. Lokit ja toisto

```sh
bash cryptanalysis/v04_deep/run_all.sh build       # gcc, check_ref, thresholds
bash cryptanalysis/v04_deep/run_all.sh practrand   # 4b (taustalla)
OMP_NUM_THREADS=12 bash cryptanalysis/v04_deep/run_all.sh main
# jälkikäteinen (luku 2):
gcc -O3 -march=native -fopenmp cryptanalysis/v04_deep/confirm_posthoc.c -lm -o build/v04d_confirm
for R in 4 5 6; do build/v04d_confirm $R 132 24; done
```

Lokit ovat hakemistossa `cryptanalysis/v04_deep/logs/`, ja niiden
tarkistussummat ovat tiedostossa `logs/SHA256SUMS`
(`cd cryptanalysis/v04_deep/logs && sha256sum -c SHA256SUMS`).
