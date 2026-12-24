# PLAQUE-256 v0.4.0 (V04_Y2): kohdennettu noin tunnin patteri

Tämä raportti koskee lukittua v0.4.0-permutaatiota (V04_Y2, SPEC.md luku 2,
`ref/plaque256_ref.py`) haarassa `v0.4-dev`. Koodi on hakemistossa
`cryptanalysis/v04_targeted/`. `CRYPTANALYSIS.md`:hen ja `paper/`-hakemistoon
ei ole koskettu. Tulokset ovat tilastollisia testejä ja mittauksia
annetuilla otoskooilla. **Ne eivät ole turvallisuustodiste eivätkä osoita
turvamarginaalia.**

## 0. Esirekisteröinti (committoitu ennen täysimittaisia ajoja)

Luku 0, harnessit ja ajuri committoidaan ennen täysimittaisia ajoja.
Tuloksia tulkitaan vain tämän luvun säännöillä. Luvussa 2.3 oleva
MILP-kalibrointi on erikseen merkitty jälkikäteiseksi.

### 0.1 Yhteiset määritelmät

- **Siemen** `0x20261224`. Jokainen satunnainen sana on
  `mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN)` (laskuripohjainen
  SplitMix64, ei riipu säiemäärästä). Virrat on nimetty kunkin harnessin
  koodissa: `DL3|R|ero` ja `CONF|R|ero` (testi 1), `DDT|luokka` ja
  `TABL|kuvio` (testi 2) sekä `RKEY|a|ero` (testi 3).
- **R-kierroksen permutaatio** on `ref.permute(block, R)` (kierrokset
  r = R−1 .. 0). **Paketti a kierroksella** käyttää a kierrosta jokaisessa
  stepissä ja säilyttää magicin `PLQ4-n08`. Se on sama kuin
  `ref.seal`, kun `PROFILES["normal"] = (a, b"PLQ4-n08")`; a = 8 on
  profiili normal sellaisenaan.
- **Yhtäpitävyys:** `check_ref.py` ajaa kunkin binäärin `--dump`-tilan ja
  vertaa 32 permutaatiovektoria (R = 1..8) sekä 20 pakettia
  (a = 2, 3, 4, 5, 8; tila `step(0x71)`:n jälkeen ja `step(0x76)`:n
  tagi) bittitarkasti referenssiin. Ajot tehdään vain, jos tarkistus on
  OK. Rivifunktio `row_y2` on sama funktio, josta tarkistettu permutaatio
  koostuu.
- **Build:** gcc 13.3.0, `-O3 -march=native -fopenmp`,
  `OMP_NUM_THREADS=10`, `nice -n 10`. Ajuri:
  `bash cryptanalysis/v04_targeted/run_all.sh main` ja (jälkikäteinen)
  `... calib`. Lokit: `cryptanalysis/v04_targeted/logs/`.

### 0.2 Testi 1: painon 3 pariteetti ja differentiaali-lineaarinen skannaus

Taustaa (V04_EXTRA_AUDIT.md luku 1.2): viimeisellä kierroksella pätee
`c′[0] = c[0] ⊕ b′[24] ⊕ a′[0]` tarkasti. Reitityksen jälkeen rivin j
sanat a′, b′, c′ ovat lähtösanoissa
r0: w10 w7 w1, r1: w6 w11 w13, r2: w2 w15 w9, r3: w14 w3 w5.

- **Maskit (17)** lähtöerossa e = P_R(x) ⊕ P_R(x ⊕ D):
  `T_j = a′[0] ⊕ b′[24] ⊕ c′[0]` (j = 0..3), parit
  `CA_j = c′[0] ⊕ a′[0]`, `CB_j = c′[0] ⊕ b′[24]`,
  `BA_j = b′[24] ⊕ a′[0]` sekä `ALL = T_0 ⊕ T_1 ⊕ T_2 ⊕ T_3`.
- **Syöte-erot (514):** kaikki 512 yksittäisbittiä. Sanojen MSB- ja
  LSB-erot (bitit 32w + 31 ja 32w) sisältyvät näihin, eikä niitä ajeta
  kahteen kertaan. Lisäksi MSB16 (0x80000000 kaikissa 16 sanassa) ja
  LSB16 (0x00000001 kaikissa 16 sanassa).
- **Otos:** R = 3 positiivinen kontrolli N = 2^20 (odotus:
  \|corr\| = 1,0 ainakin jollekin T-maskille), R = 4, 5, 6: N = 2^23
  paria / ero.
- **Kynnys:** \|z\| > 4.865 (z = corr · √N, kaksisuuntainen Bonferroni yli
  514 × 17 = 8 738 testin / R, α = 0,01).
- **Varmistus:** jokaisen R = 4..6:n 5 suurinta \|z\|-ehdokasta ajetaan
  uudelleen tuoreella virralla (`CONF`), N = 2^26. Ehdokas on vahvistettu,
  jos sen etumerkki on sama ja \|z\| > 3.090 (Bonferroni yli 5:n,
  α = 0,01). **Löydös** = skannauksessa kynnyksen ylittävä ja
  varmistuksessa vahvistettu ehdokas.

### 0.3 Testi 2: rivin empiirinen DDT ja kumoutumisten kalibrointi

Yksi V04_Y2-rivi; näyte on tasainen tila (a, b, c, d) ja tasainen
riviasema (r, j), r = 0..7, j = 0..3, eli 8 kierroksen vakiot rc ja k.

- **Osa A (DDT), N = 2^26 / luokka, 40 luokkaa.** Yksi sana
  w ∈ {a, b, c, d} × {M = 0x80000000, L = 0x00000001, Gf = yksi
  siemenestä arvottu kiinteä ero, Gr = tuore satunnainen ero joka
  näytteessä} (16 luokkaa) sekä sanaparit (6) × {MM, LL, GfGf (sama ero
  kummassakin sanassa), GrGr (riippumattomat)} (24 luokkaa). Gf ja Gr
  eivät ole 0 eivätkä M.
  Raportoidaan jokaiselle lähtösanalle P(Δ = 0) ja P(Δ = M). M-, L- ja
  Gf-luokille raportoidaan lisäksi suurin yksittäisen 128-bittisen
  lähtöeron todennäköisyys arvoineen sekä marginaali-DDT:n maksimi
  (suurin yksittäisen 32-bittisen lähtöeron todennäköisyys) kullekin
  lähtösanalle. Nollamäärälle annetaan 99 %:n yläraja 4,605 / N
  (= 2^-23,8).
- **Osa B (kalibrointitaulu), N = 2^26 / syöteluokkakuvio:** kaikki
  80 nollasta poikkeavaa kuviota {0, M, G}^4, M tarkka ja G tuore
  tasainen ero (ei 0, ei M). Taulu lähtöluokkakuvioiden määristä
  tallennetaan tiedostoon `logs/ddt_table.txt`.
- **Ei hypoteesitestiä.** Testi 2 on mittaus, eikä sille ole
  hylkäyskynnystä.

### 0.4 Testi 3: related-key ja avain–nonce

Parit (K, N) ja (K ⊕ ΔK, N ⊕ ΔN), K ja N tasaisia jokaisessa parissa.
Mitataan S1 (tila premixin ja `step(0x71)`:n jälkeen, 512 bittiä) ja
`seal(K, N, "", "")`:n tagi (`step(0x76)`:n tulos, 256 bittiä).

- **Erot (352):**
  - 256 HW 1 -avaineroa;
  - 64 avain–nonce-paria, joissa ΔK on avainsanan 12 + t bitti b
    (t = 0, 1, b = 0..31) ja ΔN noncesanan t bitti (b − 13) mod 32 (tilan
    sana 4 + t). Tämä on se noncebitti, jonka premix
    `w[4+t] += ror32(w[12+t], 13)` asettaa samaan kohtaan kuin
    avainbitin; "sama bitti" tulkitaan siis premixin kautta. Noncen
    kolmas sana (tilan w6, avainsana 14) ei ole mukana;
  - 32 kahden avainsanan eroa ΔK_i = ΔK_j = v,
    v ∈ {0x80000000, 0x00000001}, sanaparit (i, i+1 mod 8) i = 0..7,
    (i, i+4) i = 0..3 ja (i, i+2) i = 0..3.
- **Kierrokset:** a = 2 (positiivinen kontrolli), 3, 4, 5 ja 8
  (normal). N = 2^17 paria / ero.
- **Kynnykset jokaiselle a:lle erikseen:** bittikohtainen
  \|z\| > 5.505 (kaksisuuntainen Bonferroni yli 352 × 768 = 270 336
  bitin, α = 0,01). Sananollatörmäys (Δw = 0 S1:n tai tagin sanassa)
  liputetaan, kun se esiintyy ≥ 3 kertaa samalle (ero, sana)-parille
  (odotus N / 2^32 = 3,1e-5; Poissonin häntä P(≥ 3) ≈ 5e-15).

### 0.5 Savutestit ennen lukitusta ja ajoaika

Ennen committia ajettiin vain `check_ref.py` (kaikki OK) ja pienet
ajoitustestit: dl3 R = 3 ja 6 (N = 2^12..2^14), ddt 2^18, taulu 2^16,
rk a = 2 ja 8 (N = 2^10) sekä `milp_calib.py` 2^16-taululla. Niiden
lukuja ei raportoida. Ajoitusten perusteella pyydetyt otoskoot vievät
tällä koneella yhteensä noin 15 min (testi 1 noin 8 min, testi 2 noin
5 min, testi 3 alle 1 min) eivätkä 50–60 min. Otoskokoja ei suurennettu
tehtävänannosta; taulun N nostettiin 2^26:een (2^16:n savutestistä).

## 1. Tulokset

(Täydennetään ajojen jälkeen.)
