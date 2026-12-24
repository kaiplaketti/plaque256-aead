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

Tulokset (luvut 1–4) lisätään erillisessä commitissa ajojen jälkeen.
