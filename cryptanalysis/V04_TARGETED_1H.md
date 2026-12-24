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

Ajot tehtiin commitista `9a2b890` (`logs/commit.txt`: ei muutoksia
hakemistoissa `cryptanalysis/v04_targeted/` ja `ref/`) 2026-12-24.
`check_ref.py` oli OK kaikille kolmelle binäärille (`logs/check_ref.txt`).
Seinäkelloajat (s): dl3 R = 3: 8.7, R = 4: 102.4, R = 5: 121.9,
R = 6: 137.5; ddt 374.3; taulu 15.4; rk a = 2, 3, 4, 5, 8: 5.7, 6.5,
7.1, 5.3, 9.6. Yhteensä noin 15 min (ks. 0.5).

### 1.1 Yhteenveto lukituilla säännöillä

| Testi | Kontrolli | V04_Y2 |
|---|---|---|
| 1 Painon 3 DL | R = 3: 640 kpl \|corr\| = 1,0 (T-maskit), 654 ylitystä | R = 4, 5, 6: 0 ylitystä / 8 738; varmistus 0 / 5 jokaisella R:llä; **ei löydöksiä** |
| 2 Rivin DDT | — (mittaus) | ks. 1.3; halvin yksittäinen 128-bittinen ero 2^-6,0 (cd:MM) |
| 3 Related-key / avain–nonce | a = 2: 132 / 352 eroa liputettu | a = 3, 4, 5, 8: 0 / 352 liputettu |

### 1.2 Testi 1: painon 3 pariteetti ja DL

Lokit `logs/dl3_R<R>.txt`.

| R | N | ylityksiä \|z\| > 4.865 | \|corr\| = 1 | suurin \|z\| (maski, ero) | varmistus N = 2^26 |
|---|---|---|---|---|---|
| 3 (kontrolli) | 2^20 | 654 | 640 | 1024 (T0..T3, corr +1) | — |
| **4** | 2^23 | **0** | 0 | 3.933 (CB3, w0.b12) | 0 / 5; tuoreet z: +1.84, +0.19, +0.58, −0.73, +0.22 |
| **5** | 2^23 | **0** | 0 | 4.001 (CA3, w12.b1) | 0 / 5; tuoreet z: −1.69, +0.32, −0.83, −0.17, −0.50 |
| **6** | 2^23 | **0** | 0 | 3.848 (T0, w7.b15) | 0 / 5; tuoreet z: −0.01, +1.68, +0.36, −0.87, −1.21 |

- **R = 3 -kontrolli.** Jokaisella T_j-maskilla on täsmälleen 160 eroa,
  joilla corr = +1,0. Pari- ja ALL-maskeilla \|corr\| = 1 -tapauksia ei
  ole (suurin \|z\| ≤ 4.05). Loput 14 ylitystä ovat T-maskeissa
  \|corr\| < 1:llä, koska muiden maskien maksimit jäävät kynnyksen alle.
  Rakenne on siis juuri painon 3 kolmikko. Sen osaparit eivät yksinään
  ole vinoja.
- **R = 4..6.** Yksikään 8 738 testistä ei ylitä kynnystä. Kunkin R:n
  5 suurinta ehdokasta (\|z\| 3.3–4.0) jäävät tuoreella otoksella
  N = 2^26 alle \|z\| = 1.9:n, ja etumerkki vaihtuu useimmilla.
  Kaikki ovat kohinaa.
  Otoksella N = 2^23 kynnys vastaa \|corr\|:ia 1.68e-3, joten pienempiä
  DL-korrelaatioita tämä skannaus ei havaitse.

### 1.3 Testi 2: rivin empiirinen DDT

Loki `logs/ddt.txt`, N = 2^26 / luokka. Nollamäärän 99 %:n yläraja on
2^-23,8. "Suurin 128-bit" = suurimman yksittäisen lähtöeron (a′, b′, c′, d′)
todennäköisyys; 2^-26 tarkoittaa, että mikään arvo ei toistunut.

| Luokka | suurin 128-bit (arvo) | marginaali-DDT max a′ / b′ / c′ / d′ (log2) | huomio |
|---|---|---|---|
| a:M | 2^-24,0 | 0 / −19,9 / −20,4 / −23,7 | a′ = M aina (Pr = 1), b′ = M 2^-19,9 |
| a:L | 2^-24,0 | −1,0 / −15,3 / −15,3 / −22,4 | |
| b:M | 2^-24,0 | 0 / 0 / −1,0 / −24,0 | a′ ei muutu, b′ = M aina, c′ = 0x80 2^-1 |
| b:L | 2^-24,4 | 0 / −1,0 / −1,0 / −24,0 | |
| c:M | 2^-26 | −19,8 / −23,4 / −22,3 / −24,0 | |
| d:M | 2^-26 | −19,8 / −23,4 / −20,8 / −23,2 | |
| **cd:MM** | **2^-6,00** (`00000000 00000080 00000000 80000000`) | 0 / −5,0 / −6,0 / −6,0 | d + c -summan M-erot kumoutuvat (a′ = 0 aina) |
| **cd:LL** | **2^-7,01** (`00000000 01000000 00000000 00000001`) | −1,0 / −7,0 / −6,0 / −6,0 | |
| ab:LL | 2^-25,0 | −1,0 / −15,4 / −16,3 / −23,7 | |
| muut 31 luokkaa (L, Gf, parit) | ≤ 2^-25 | yksittäiset sanat ≤ −14,9 (b:Gf b′) | |

**Tarkka M → M -säilyminen** (P(Δw′ = 0x80000000)):

- deterministisesti: a:M → a′ ja b:M → b′ (Pr = 1), ab:MM → a′ (Pr = 1);
- todennäköisesti: cd:MM → b′ 2^-5,0 ja d′ 2^-6,0; a:M → b′ 2^-19,9;
  c:M, d:M, bc:MM, bd:MM → a′ 2^-19,7..−20,0; ac:MM → c′ 2^-19,7;
  ab:MM → c′ 2^-20,1;
- muut M-säilymiset ≤ 2^-20,7 (suurin d:M → c′), useimmat 0 / 2^26.

**Sanakumoutumiset** (P(Δw′ = 0), kun syötteessä on ero):

- M-erot: cd:MM → a′ = 0 aina (M + M = 0) ja c′ = 0 2^-6,0;
  ab:MM → b′ = 0 2^-20,1; ac:MM → a′ 2^-20,2, b′ 2^-20,1;
  ad:MM → a′ 2^-20,1; a:M → c′ 2^-21,1;
- G-erot: cd:GfGf → a′ = 0 2^-16,0 (sama ero c:ssä ja d:ssä);
  ad:GfGf → a′ 2^-25,0; Gr-luokissa ≤ 2^-26 tai 0;
- yksittäinen b-ero ei koskaan muuta a′:ta (a′ ei riipu b:stä), mikä ei
  ole kumoutuminen.

**Kalibrointitaulu** (`logs/ddt_table.txt`, 80 kuviota × 2^26): yhden
sanan M-syötteillä yleisin lähtökuvio on Pr ≈ 1 (esim.
`.M.. → .MGG` 2^26 / 2^26, `M... → MGGG` 1 − 2^-19,2). `..MM`:n
jakauma on `.GGG` 95,3 %, `.MGG` 2^-5,0 ja `.G.M` 2^-6,0.

### 1.4 Testi 3: related-key ja avain–nonce

Lokit `logs/rk_a<a>.txt`, N = 2^17 paria / ero, 352 eroa.

| a | liputettuja eroja | suurin \|z\| S1 | suurin \|z\| tagi | sananollia yhteensä (S1 + tagi) |
|---|---|---|---|---|
| 2 (kontrolli) | 132 | 362.0 | 3.989 | 34 502 513 (kaikki S1:ssä) |
| **3** | **0** | 4.337 | 4.519 | 1 |
| **4** | **0** | 4.629 | 4.430 | 0 |
| **5** | **0** | 4.359 | 4.574 | 0 |
| **8 (normal)** | **0** | 4.778 | 4.674 | 0 |

- **a = 2.** Liputettuina ovat avainsanojen 1 ja 5 HW 1 -erot (64), kaikki
  64 avain–nonce-paria ja 4 kahden avainsanan eroa (KK.2,3 ja KK.6,7,
  MSB ja LSB). Jokaisella niistä on S1-sanoja, joiden ero on 0
  kaikissa 2^17 parissa (useimmin S1:n w6, w14, w2, w10). Tagi ei
  liputu a = 2:lla (3 steppiä = 6 kierrosta).
- **a ≥ 3.** Yksikään ero ei ylitä bittikynnystä 5.505. Ainoa
  sananolla (a = 3, yksi S1-sana yhdessä parissa) jää kynnyksen ≥ 3
  alle. Ryhmittäiset maksimit (HW 1 / avain–nonce / kaksi sanaa) ovat
  a = 8:lla 4.778 / 4.674 / 4.298.

## 2. Jälkikäteinen kalibrointi (ei ennalta rekisteröity)

Tämä luku ei ole testi. `milp_calib.py` laskee
V04_EXTRA_AUDIT.md:n MILP-OPT-polkujen rivisiirtymille
log2 P(lähtökuvio | syötekuvio) kalibrointitaulusta ja summaa ne
(rivit riippumattomiksi oletettuina, G tasaisena). Nollamäärä korvataan
ylärajalla 4,605 / 2^26, jolloin summa on yläraja (≤). Komento:
`bash cryptanalysis/v04_targeted/run_all.sh calib`, loki
`logs/milp_calib_posthoc.txt`.

| Ongelma | R | MILP-polkuja | paras log2 P (rivit + kumoutumiset) | huonoin log2 P |
|---|---|---|---|---|
| 1 → 1, B | 4 | 24 | ≤ −214,2 (9+5c) | ≤ −239,8 |
| 1 → 1, B | 5 | 196 | ≤ −239,2 (12+4c) | ≤ −332,6 |
| 1 → 1, B | 6 | 240 | ≤ −306,1 (15+2c) | ≤ −407,0 |
| gen A / B | 2 | 1 / 1 | −24,4 / ≤ −23,8 | |
| gen A / B | 3 | 1 / 1 | ≤ −72,0 / −45,8 | |
| gen A / B | 4 | 1 / 1 | ≤ −142,8 / ≤ −119,6 | |
| gen A / B | 5 | 1 / 1 | ≤ −206,4 / ≤ −206,4 | |
| gen A / B | 6 | 1 / 1 | ≤ −246,1 / ≤ −250,1 | |

Tulkinta ja varaukset:

- Kaikki 1 → 1 -polut sisältävät vähintään yhden rivisiirtymän, jota ei
  nähty 2^26 näytteessä tasaisella G:llä. Niiden kalibroitu
  todennäköisyys on R = 4:llä enintään 2^-214. MILP:n 1 → 1 -tulokset
  ovat siis sanatason mahdollisuuksia, eivät käyttökelpoisia
  differentiaalipolkuja.
- MILP minimoi aktiivisia rivejä, ei todennäköisyyttä. Taulukon gen-luvut
  ovat siksi vain yhden MILP:n palauttaman polun arvoja, eivät pienimpiä
  mahdollisia: R = 3:lla saman rivimäärän (5) polut antavat −72,0 ja
  −45,8. Todennäköisyyspainotettu haku voisi löytää parempia polkuja.
- Tasainen G ei kuvaa todellisia polkuja. Esimerkiksi cd:MM-tyyppiset
  rakenteet (1.3) antavat yhdelle riville 2^-6 ja 2^-5 siirtymiä, kun
  taas tasaisella G:llä vastaava G → M tai G → 0 on lähes aina 0 / 2^26.
  Bittitason polku voi olla huomattavasti todennäköisempi kuin tämä
  luokkatason arvio, tai epätodennäköisempi.

## 3. Rajoitteet

- Tilastollisia testejä ja mittauksia annetuilla otoskooilla; ei
  turvallisuustodistetta, ei turvamarginaalia, ei korvaa riippumatonta
  tarkastelua.
- Testi 1 kattaa vain 17 viimeisen kierroksen maskia ja painon 1
  syöte-erot sekä MSB16 ja LSB16 (näistä kahdesta ei ylityksiä millään
  R:llä, koska kokonaisylityksiä R ≥ 4:llä on 0). Havaintoraja N = 2^23:lla on
  \|corr\| ≈ 1,7e-3.
- Testi 2 mittaa yhden rivin, satunnaistetuilla vakioilla (r = 0..7).
  Gf on yksi arvottu ero luokkaa kohden, joten se ei edusta kaikkia
  G-eroja. Marginaali-DDT:n maksimi 2^-24 tarkoittaa yhtä toistuvaa
  arvoa 2^26:ssa.
- Testi 3: N = 2^17 havaitsee bittivinouman \|ε\| ≳ 7,6e-3. Avain–nonce-
  parit kattavat vain noncesanat 0 ja 1 (tilan w4, w5), ei sanaa 2 (w6).
  Pakettitesti käyttää tyhjää AD:tä ja viestiä.
- Koneella ajettiin samaan aikaan muita prosesseja. Tämä ei vaikuta
  tuloksiin, koska kaikki satunnaisuus on siemenestä johdettua.

## 4. Lokit

`cryptanalysis/v04_targeted/logs/` (sha256: `logs/SHA256SUMS`):
`check_ref.txt`, `commit.txt`, `dl3_R{3,4,5,6}.txt`, `ddt.txt`,
`ddt_table.txt`, `ddt_table_run.txt`, `rk_a{2,3,4,5,8}.txt`,
`milp_calib_posthoc.txt` ja `*.time`.
