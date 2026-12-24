# PLAQUE-256 v0.4.0 (V04_Y2): itsenäinen lisäkryptoanalyysipatteri

Tämä raportti koskee lukittua v0.4.0-permutaatiota (V04_Y2, SPEC.md luku 2,
`ref/plaque256_ref.py`) haarassa `v0.4-dev`. `CRYPTANALYSIS.md`:hen ei ole
koskettu. Tulokset ovat tilastollisia testejä ja sanatason malleja annetuilla
otoskooilla. **Ne eivät ole turvallisuustodiste eivätkä osoita
turvamarginaalia.**

## 0. Ennakkoon lukitut parametrit (committoitu ennen ajoja)

Tämä luku on kirjoitettu ja committoitu yhdessä harnessien kanssa ennen
yhtäkään täysimittaista ajoa. Ennen committia ajettiin vain pienet savutestit
(ks. 0.4). Tuloksia ei tulkita muilla kuin tässä luetelluilla säännöillä.

### 0.1 Yhteiset määritelmät

- **Siemen:** `0x20261224` kaikissa testeissä. C-harnesseissa jokainen syöte
  on `mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN)` (SplitMix64,
  laskuripohjainen, ei riipu säiemäärästä). Python-harnessit käyttävät
  `numpy.random.default_rng(SEED + offset)` ja `torch.manual_seed(SEED)`.
- **Supistettu R-kierroksen permutaatio** on `ref.permute(block, R)`, eli
  kierrokset `r = R-1 .. 0` (täyden permutaation viimeiset R kierrosta).
- **V03** on v0.3.0:n rivi (`a ^= d ^ rc`, `c ^= b`, sama reititys) ja on
  mukana vain vertailuna testissä 1.
- **Yhtäpitävyys referenssiin:** `check_ref.py` ajaa kunkin C-binäärin
  `--dump`-tilan ja vertaa 64 permutaatiovektoria (V04_Y2 ja V03,
  R = 1..8) ja 4 pakettia (tila `step(0x71)`:n jälkeen ja
  `ref.seal(key, nonce, "", "")`:n tagi) referenssiin. `milp_y2.py --selftest`
  ja `neural.py --selftest` vertaavat numpy-toteutusta `ref.permute`-funktioon
  R = 1..8. Ajot tehdään vain, jos kaikki tarkistukset ovat OK.

### 0.2 Testit ja lukitut kynnykset

| # | Testi | Harness | Otos | Lukittu sääntö |
|---|---|---|---|---|
| 1 | GF(2)-rankkiskannaus, Pr = 1 -erorelaatiot | `v04_extra/rank4.c` | 640 yhteistä peruspistettä / ero; liputetut uudelleen 4096 tuoreella | def = 512 − rank{e_n ⊕ e_0} > 0 liputetaan (satunnaisfunktiolle P ≈ 2^-127 / ero) |
| 2 | Lineaariskannaus | `v04_extra/linscan.c` | N = 2^24 / maskipari | \|z\| > 5.510 (kaksisuuntainen Bonferroni, 278 784 paria / R, α = 0.01) |
| 3a | Integral / saturation | `v04_extra/integral.c integral` | T = 32 rakennetta / solu | yksikin tasapainoinen bitti (XOR-summa 0 kaikissa 32 rakenteessa) R ≥ 3:lla |
| 3b | Ääriavaimet, `step(0x71)` ja `step(0x76)` | `v04_extra/integral.c keys` | 2^20 laskurinoncea / avain, 368 avainta | \|z\| > Bonferroni (368 × 768 bittiä, α = 0.01, ≈ 5.51); yhtäsuuria sanapareja S1:ssä ≥ 5 / avain; yksikin 64-bittisen tagietuliitteen törmäys |
| 4 | {0, M, G} -sanatason MILP | `v04_extra/milp_y2.py` | deterministinen | ei kynnystä; raportoidaan optimit, INFEAS ja T/O (HiGHS, 60 s / kutsu) |
| 5 | Gohr-tyyppinen neuroerotin | `v04_extra/neural.py` | 1 000 000 opetus- + 100 000 validointiparia / (Δ, R) | viimeisen epookin validointitarkkuus > 0.50791 (0.5 + 5σ) |

Testikohtaiset yksityiskohdat:

1. **Rankki.** Erojoukot: kaikki 512 yksittäisbittiä, kaikki 130 816
   bittiparia, kaikki 65 535 epätyhjää MSB-osajoukkoa (`D[w] = 0x80000000`,
   `w ∈ S`) ja kaikki 65 535 LSB-osajoukkoa (`D[w] = 1`). Ajot: V04_Y2
   R = 4 (pyydetty), lisäksi V04_Y2 R = 3 ja R = 5 sekä V03 R = 4 ja R = 5
   (v0.3.0-vertailu samalla harnessilla; repossa ei ole aiempaa
   committoitua v0.3.0:n rankkiskannausta).
2. **Lineaari.** 528 maskia kummallakin puolella: 512 yksittäisbittiä ja
   16 sanakolmikkoa (bitit 0, 24, 31, maski `0x81000001`); kaikki
   528 × 528 paria samoista N = 2^24 syötteestä. R = 3, 4, 5 (pyydetty);
   R = 1, 2 tiedoksi; R = 0 (identiteetti) laskennan kontrolli, jolla
   odotetaan täsmälleen 528 ylitystä (\|z\| = 4096).
3. **Integral.** Jokainen sana w = 0..15, aktiivisten bittien määrä
   s = 8 ja 16, sijainti lo (bitit 0..s−1) ja hi (bitit 32−s..31);
   R = 1..5 (R = 1, 2 positiivisia kontrolleja). Lisäksi raportoidaan
   suurin nollasummien määrä 32:sta (Bonferronin raja 512 bitin yli
   α = 0.01: 29/32).
   **Ääriavaimet** (lista `logs/keys_list.txt`): nolla, 0xFF..FF, kaikki 256
   HW 1 -avainta, 32 HW 255 -avainta, 32 siemennettyä HW 2 -avainta,
   18 toistuvan 32-bittisen sanan avainta (10 kiinteää, 8 satunnaista),
   8 toistuvan tavun avainta, 4 A‖A-avainta (128-bittinen A) ja
   16 satunnaista kontrolliavainta. Profiili normal (8 kierrosta),
   nonce = laskuri 0..2^20 − 1. Mitataan S1 (tila premixin ja
   `step(0x71)`:n jälkeen, 512 bittiä) ja tyhjän viestin tagi
   (`step(0x76)`:n tulos, 256 bittiä).
4. **MILP.** Rivitaulu johdetaan V04_Y2-rivistä operaatioittain
   (säännöt `milp_y2.py`:n alussa); `--selftest` tarkistaa, että jokainen
   oikeasta rivistä otannalla havaittu luokkasiirtymä on taulussa.
   Mittarit: aktiiviset rivit ja sanakumoutumiset. Tila A kieltää
   kumoutumiset, tila B sallii ne ja minimoi leksikografisesti
   (kumoutumiset, rivit). Ongelmat: gen (mikä tahansa nollasta poikkeava
   syöte-ero) ja kaikki 256 1 → 1 -paria (syöte-ero vain sanassa i,
   lähtöero vain sanassa o), R = 1..6, A ja B. Tämä mittari ei ole sama
   kuin v0.3.0:n luvun 8.4 "aktiiviset ei-MSB-rivit", eikä lukuja verrata
   suoraan.
5. **Neuro.** Δw0 = 0x80000000 (sana 0) ja Δw1 = 0x00000001 (sana 1),
   R = 3, 4, 5 (pyydetty) ja R = 2 positiivinen kontrolli. Verkko ja
   opetus: `neural.py`:n alussa (5 residuaalilohkoa, 20 epookkia,
   Adam 1e-3 kosinilla, erä 5000).

### 0.3 Ympäristö ja komennot

- Ajurit: `bash cryptanalysis/v04_extra/run_all.sh cpu`, `... milp`,
  `... neural` (repon juuresta). Lokit: `cryptanalysis/v04_extra/logs/`.
- C: gcc 13.3.0, `-O3 -march=native -fopenmp`, `OMP_NUM_THREADS=6`,
  `nice -n 15` (rinnakkainen yöajo käyttää samaa konetta).
- MILP: `~/.venvs/cuda-backends` (scipy 1.18.1, HiGHS). Neuro:
  `~/.venvs/pytorch-cu118` (torch 2.7.1+cu118, RTX 3060 Laptop GPU).
- Kone: AMD Ryzen 9 5900HX, 16 säiettä, WSL2.

### 0.4 Savutestit ennen lukitusta

Ennen tätä committia ajettiin vain: `check_ref.py` (kaikki OK), MILP
`--selftest` (numpy = ref; 116 havaittua siirtymää, 0 taulun ulkopuolella;
taulussa 3108 nollasta poikkeavaa siirtymää, 967 ilman kumoutumista),
`neural.py --selftest` (OK), lineaariskannaus R = 0, 1 ja 5 pienillä N
(2^12..2^18), ääriavaimet 2^10..2^12 noncella sekä viisi yksittäistä
MILP-solua ajoituksen arvioimiseksi. Näistä ei raportoida tuloksia. Ne
johtivat kahteen muutokseen ennen lukitusta: lineaariskannauksen
kontrolliksi R = 0, koska R = 1 ei ole positiivinen kontrolli
yksittäisbittimaskeille, ja yhtäsuurten sanaparien kynnykseksi ≥ 5
(odotusarvo 0.029 / avain).

## 1. Tulokset

Kaikki ajot tehtiin commitista `1bde149` puhtaasta työpuusta (MILP-loki:
`dirty=False`) 2026-12-24 klo 20.23–21.50 (jälkikäteinen gen-ajo luvussa 1.8 erikseen). Kaikki yhtäpitävyystarkistukset
olivat OK (`logs/check_ref.txt`, `logs/milp_selftest.txt`,
`logs/neural_selftest.txt`). Rinnakkainen yöajo (`v040_overnight` ja
PractRand) käytti samaa konetta koko ajan (kuormitus noin 29), joten
seinäkelloajat ovat vain suuntaa antavia.

### 1.1 Yhteenveto lukituilla säännöillä

| # | Testi | V04_Y2 R = 3 | V04_Y2 R = 4 | V04_Y2 R = 5 | Kontrolli |
|---|---|---|---|---|---|
| 1 | Rankki: eroja, joilla def > 0 (262 398:sta) | **47 960** (max def 2) | **0** | **0** | V03: R = 4 **8 370** (max def 64), R = 5 **0** |
| 2 | Lineaari: max \|z\| (528 × 528 paria, N = 2^24) | 4.792 | 4.587 | 5.093 | R = 0: 528 ylitystä, \|z\| = 4096 |
| 3a | Integral: tasapainoisia bittejä (64 solua) | 0 | 0 | 0 | R = 1: 26 424, R = 2: 4 933 |
| 3b | Ääriavaimet (8R, kiinteä) | — | — | — | 0 / 368 avainta liputettu, max \|z\| 4.656 |
| 4 | MILP 1 → 1, tila B: min (rivit + kumoutumiset) | INFEAS 256/256 | 10+4c | 13+1c | R = 6: 15+1c; tila A INFEAS kaikilla R |
| 5 | Neuro: validointitarkkuus Δw0 / Δw1 | 0.50097 / 0.49896 | 0.49963 / 0.49959 | 0.50153 / 0.49955 | R = 2: 1.00000 / 1.00000 |

Lukittujen sääntöjen mukaan V04_Y2 ylittää kynnyksen vain testissä 1
kierroksella R = 3. Testeissä 2, 3a, 3b ja 5 mikään R = 3..5 -arvo ei ylitä
kynnystä. Testi 4 raportoidaan ilman kynnystä.

### 1.2 Testi 1: GF(2)-rankkiskannaus

Komento: `build/v04x_rank4 <Y2|V03> <R> --flagged logs/rank_<V>_R<R>_flagged.txt`.
640 peruspistettä (virta `RANK|1`), liputetut uudelleen 4096 tuoreella
pisteellä (virta `RANK|2`). Jokainen liputettu ero vahvistui
(`n_conf>0` = `n_def>0` kaikissa ajoissa, ja V04_Y2 R = 3:lla
def_confirm = def kaikille 47 960 erolle).

| Variantti, R | bit1 (512) | bit2 (130 816) | msb (65 535) | lsb (65 535) | max def | Seinäkello |
|---|---|---|---|---|---|---|
| V04_Y2, R = 3 | 512 | 46 852 | 478 | 118 | 2 | 6:24 |
| **V04_Y2, R = 4** | **0** | **0** | **0** | **0** | 0 | 1:27 |
| V04_Y2, R = 5 | 0 | 0 | 0 | 0 | 0 | 1:36 |
| V03, R = 4 | 256 | 8 072 | 30 | 12 | 64 | 2:47 |
| V03, R = 5 | 0 | 0 | 0 | 0 | 0 | 2:12 |

- **Vertailu v0.3.0:aan.** Samalla harnessilla V03:n Pr = 1 -relaatiot
  loppuvat siirryttäessä R = 4 → R = 5, V04_Y2:n siirryttäessä
  R = 3 → R = 4. V04_Y2:lla tämä raja on siis yhden kierroksen
  aikaisemmin. V03:n R = 4 -relaatiot ovat myös paljon suurempia:
  yksittäisbiteillä def 18..33 (256 bittiä, sanoissa b ja c, eli
  w ≡ 1, 2 mod 4) ja MSB-eroilla def 64, esimerkiksi
  `D = 0x80000000` sanoissa w1 ja w2 (saman rivin b ja c).
- **V04_Y2 R = 3:n rakenne.** Jokainen yksittäisbitti antaa def 1 tai 2
  (384 + 128). Relaatiot ovat painoltaan 3. Esimerkiksi Δw0 = 0x80000000
  antaa `Δw2.b0 ⊕ Δw9.b0 ⊕ Δw15.b24 = 0`, ja Δw1 = 1 antaa sen lisäksi
  relaation `Δw1.b0 ⊕ Δw7.b24 ⊕ Δw10.b0 = 0`.
  Nämä ovat viimeisen kierroksen yhden rivin a′-, rev32(b′)- ja c′-bitit:
  rivin yhtälöstä `c′ = c + rev32(b′) + a′` seuraa
  `c′₀ = c₀ ⊕ b′₂₄ ⊕ a′₀`, joten relaatio pätee aina, kun Δc₀ = 0
  viimeisen kierroksen syötteessä. Relaatio on poimittu erikseen
  numpylla (2000 paria, siemen 0x20261224 + 77). Se on jälkikäteinen
  tulkinta, ei lukittu testi.

### 1.3 Testi 2: lineaariskannaus

Komento: `build/v04x_linscan Y2 <R> 24`, N = 2^24 jaetut syötteet / R
(virta `LINS|R`), 278 784 maskiparia / R, kynnys \|z\| > 5.510.

| R | max \|z\| | korrelaatio | syötemaski → lähtömaski | ylityksiä | keskim. z² |
|---|---|---|---|---|---|
| 0 (kontrolli) | 4096 | +1 | w0.b0 → w0.b0 | 528 (täsmälleen diagonaali) | — |
| 1 | 5.094 | +1.24e-3 | w12.b7 → w1.b20 | 0 | 1.0040 |
| 2 | 4.635 | −1.13e-3 | w8.b12 → w13.b18 | 0 | 0.9975 |
| **3** | **4.792** | +1.17e-3 | w9.b25 → w13.b1 | 0 | 0.9978 |
| **4** | **4.587** | −1.12e-3 | w14.b19 → w6.b17 | 0 | 0.9999 |
| **5** | **5.093** | −1.24e-3 | w7.b4 → w3.b11 | 0 | 1.0010 |

Kolmikkomaskien vahvimmat (bit → kolmikko, kolmikko → bit,
kolmikko → kolmikko): R = 3: 4.000 / 3.806 / 3.301; R = 4:
4.091 / 4.087 / 4.123; R = 5: 3.663 / 3.986 / 2.738 (kaikki
`logs/linscan_Y2_R<R>.txt`). Keskimääräinen z² on kaikilla R = 1..5
lähellä arvoa 1, joten tällä maskijoukolla ja otoksella mikään
korrelaatio ei erotu kohinasta, ei edes R = 1:llä. Tämä johtuu siitä, että
jokainen lähtösana saa datariippuvasti rotatoidun summan. Siksi R = 1 ei
ole tämän maskijoukon positiivinen kontrolli, ja laskennan oikeellisuus on
tarkistettu R = 0:lla. Testi 1:n painon 3 relaatio (bitit kolmessa eri
sanassa) ei kuulu tähän maskijoukkoon.

### 1.4 Testi 3a: integral / saturation

Komento: `build/v04x_integral integral`. Solu = (R, sana, s, sijainti),
64 solua / R, T = 32 rakennetta / solu (virta `INTG|solu`).

| R | soluja, joissa tasapainoisia bittejä | tasapainoisia bittejä yhteensä | max nollasummia / 32 |
|---|---|---|---|
| 1 (kontrolli) | 64 / 64 | 26 424 | 32 |
| 2 (kontrolli) | 64 / 64 | 4 933 | 32 |
| **3** | **0 / 64** | **0** | 28 |
| **4** | **0 / 64** | **0** | 26 |
| **5** | **0 / 64** | **0** | 27 |

Suurin nollasummien määrä R ≥ 3:lla on alle ennalta lasketun rajan 29/32
(R = 3: sana 10, s = 8, lo). Myöskään 16-bittisillä aktiivisilla
joukoilla ei ole tasapainoisia bittejä R = 3:lla.

### 1.5 Testi 3b: ääriavaimet

Komento: `build/v04x_integral keys 20`. 368 avainta × 2^20 noncea,
profiili normal, Bonferroni-raja \|z\| > 5.512 (282 624 testiä).

| Avainluokka | avaimia | max \|z\| (S1 tai tagi) | yhtäsuuria sanapareja S1:ssä (summa / max per avain) | 64-bit tagitörmäyksiä |
|---|---|---|---|---|
| nolla 0x00..00 | 1 | 3.432 | 0 / 0 | 0 |
| 0xFF..FF | 1 | 3.229 | 0 / 0 | 0 |
| HW 1 | 256 | 4.656 | 8 / 1 | 0 |
| HW 2 | 32 | 4.311 | 2 / 1 | 0 |
| HW 255 | 32 | 4.031 | 1 / 1 | 0 |
| toistuva 32-bit sana | 18 | 4.391 | 0 / 0 | 0 |
| toistuva tavu | 8 | 4.391 | 0 / 0 | 0 |
| A ‖ A (128 bit) | 4 | 3.875 | 0 / 0 | 0 |
| satunnainen (kontrolli) | 16 | 4.014 | 1 / 1 | 0 |

Liputettuja avaimia on 0 / 368. Yhtäsuuria sanapareja on yhteensä 12
(odotus 368 × 0.0293 ≈ 10.8), enintään 1 per avain. Ääriavainten suurin
\|z\| (4.656) on samaa luokkaa kuin 282 624 riippumattoman testin
odotettu maksimi (noin 4.6–4.7).

### 1.6 Testi 4: {0, M, G} -MILP

Komento: `milp_y2.py --time-limit 60 --jobs 4`, 3 084 MILP-kutsua,
seinäkello 3 084 s. Rivitaulussa on 3108 nollasta poikkeavaa siirtymää,
joista 967 ilman kumoutumista.

**1 → 1 -parit (256 / R):**

| R | A: OPT / INFEAS / T/O | B: OPT / INFEAS / T/O | B: minimi | B: yleisimmät arvot |
|---|---|---|---|---|
| 1 | 0 / 256 / 0 | 4 / 252 / 0 | 1+2c | 1+2c (sana c → sama sana c) |
| 2 | 0 / 256 / 0 | 0 / 256 / 0 | — | — |
| 3 | 0 / 256 / 0 | 0 / 256 / 0 | — | — |
| 4 | 0 / 256 / 0 | 24 / 232 / 0 | 10+4c | 10+4c, 9+5c, 10+5c (8 kpl kutakin) |
| 5 | 0 / 256 / 0 | 196 / 60 / 0 | 13+1c | 13+3c (76), 13+2c (56), 13+1c (12) |
| 6 | 0 / 256 / 0 | 240 / 0 / 16 | 15+1c | 16+2c (77), 16+1c (64), 15+2c (47), 15+1c (16) |

- Ilman kumoutumisia (A) mikään 1 → 1 -pari ei ole mahdollinen millään
  R = 1..6. Kumoutumiset sallien (B) R = 2, 3 ovat kokonaan INFEAS.
- R = 5:n 12 parilla on polku, jossa on vain yksi kumoutuminen ja
  13 aktiivista riviä, esimerkiksi (i, o) = (0, 0) (polku lokissa
  `logs/milp.jsonl`). R = 6:lla minimi on 15+1c.
- R = 6, B: 16 solua T/O (60 s), kaikki lähtösanoihin o ∈ {1, 5, 13}.
  Niistä ei raportoida arvoa.
- **Mallin rajoitteet.** Kumoutumisille ja M-luokan säilymiselle ei anneta
  bittitason hintaa. Erityisesti rotaatio samalla määrällä voi pitää M:n
  M:nä (todennäköisyys noin 1/32), ja malli sallii sen ilmaiseksi. Siksi
  luvut ovat sanatason abstraktion optimeja, eivät
  todennäköisyysrajoja.

**gen (mikä tahansa syöte-ero), lukittu 60 s raja:** R = 1: A 1, B 1+0c;
R = 2: A 2, B T/O; R = 3..6: A ja B T/O. Lukittu ajo ei siis anna
yleistä alarajaa R ≥ 3:lle. Jälkikäteinen 600 s ajo (luku 1.8, ei ennalta
rekisteröity) antaa kaikille soluille OPT: A = B = 2, 5, 8, 11, 13
aktiivista riviä R = 2..6:lle, 0 kumoutumista.

### 1.7 Testi 5: Gohr-tyyppinen neuroerotin

Komento: `neural.py --rounds 2,3,4,5 --epochs 20`, 1 000 000
opetus- ja 100 000 validointiparia / (Δ, R), kynnys 0.50791.

| R | Δ | validointitarkkuus (viimeinen epookki) | z | opetustarkkuus (100k) | erotin? |
|---|---|---|---|---|---|
| 2 (kontrolli) | Δw0 = 0x80000000 | 1.00000 | +316.2 | 1.00000 | kyllä |
| 2 (kontrolli) | Δw1 = 0x00000001 | 1.00000 | +316.2 | 1.00000 | kyllä |
| 3 | Δw0 | 0.50097 | +0.61 | 0.77545 | ei |
| 3 | Δw1 | 0.49896 | −0.66 | 0.78074 | ei |
| 4 | Δw0 | 0.49963 | −0.23 | 0.77470 | ei |
| 4 | Δw1 | 0.49959 | −0.26 | 0.77994 | ei |
| 5 | Δw0 | 0.50153 | +0.97 | 0.77766 | ei |
| 5 | Δw1 | 0.49955 | −0.28 | 0.77782 | ei |

R = 3..5:llä
verkko ylisovittaa opetusdataan (opetustarkkuus noin 0.78, validointi
0.5).

**Tärkeä rajoite:** testi 1 osoittaa, että R = 3:lla on Pr = 1 -relaatio
juuri näille syöte-eroille (painon 3 relaatio kolmessa eri sanassa, luku
1.2). Ideaalinen erotin saisi sillä tarkkuuden noin 0.75. Tämä verkko ei
löytänyt sitä. Neuroerottimen negatiivinen tulos R = 3..5:llä ei siis
osoita, ettei rakennetta ole. Se kertoo vain, ettei tämä arkkitehtuuri ja
opetus löytänyt sitä.

### 1.8 Jälkikäteinen, ei ennalta rekisteröity: gen-MILP 600 s rajalla

Tämä ajo **ei ollut ennalta rekisteröity**. Se tehtiin lukitun ajon
jälkeen, koska gen-solut päättyivät 60 s rajalla T/O:hon. Lukitun ajon
tulokset (luku 1.6) jäävät ennalleen. Komento:
`milp_y2.py --only gen --rounds 2,3,4,5,6 --time-limit 600 --jobs 5
--log logs/milp_gen600_posthoc.jsonl`. Ajo tehtiin commitista `f692177`
(rinnakkaisen istunnon `CRYPTANALYSIS.md`-commit; `cryptanalysis/v04_extra/`
ja `ref/` ovat identtiset commitin `1bde149` kanssa), `dirty=False`.
Kaikki 10 solua päättyivät OPT, ja solverin kokonaisaika oli 326.9 s
(pisin solu R = 6 B, 265 s; lukitussa ajossa sama malli ei ehtinyt 60 s:ssa
kuormitetulla koneella).

| R | A: aktiivisia rivejä (ei kumoutumisia) | B: rivit + kumoutumiset |
|---|---|---|
| 1 (lukittu ajo) | 1 | 1+0c |
| 2 | 2 | 2+0c |
| 3 | 5 | 5+0c |
| 4 | 8 | 8+0c |
| 5 | 11 | 11+0c |
| 6 | 13 | 13+0c |

- Kumoutumisten salliminen (B) ei pienennä yleistä minimiä millään
  R = 1..6. Optimipolut ovat kumoutumattomia.
- R = 6:n optimipolku (A) alkaa yhdestä M-sanasta (w15) ja kulkee
  13 aktiivisen rivin kautta (polku `logs/milp_gen600_posthoc.txt`).
- Mittari on sanatason aktiivisten rivien määrä ilman bittitason
  todennäköisyyksiä (ks. luvun 1.6 rajoitteet). Luvut eivät ole suoraan
  verrattavissa v0.3.0:n luvun 8.4 gen(A)-arvoihin (0, 1, 4, 8, 12, 16,
  20, 24), joiden mittari on "aktiiviset ei-MSB-rivit" ja joiden rivitaulu
  on eri.

## 2. Rajoitteet

- Kaikki testit ovat tilastollisia testejä tai sanatason malleja
  annetuilla otoskooilla, maskijoukoilla ja eroilla. Ne eivät ole
  turvallisuustodiste, eivät osoita turvamarginaalia eivätkä korvaa
  riippumatonta tarkastelua.
- Rankkiskannaus näkee vain relaatiot, jotka pätevät kaikissa 640 parissa
  (empiirisesti Pr = 1). Todennäköisyydellä < 1 päteviä relaatioita se ei
  mittaa. Erojoukot rajoittuvat painoon ≤ 2 sekä MSB- ja
  LSB-osajoukkoihin.
- Lineaariskannauksen maskit rajoittuvat yksittäisbitteihin ja saman sanan
  kolmikkoon {0, 24, 31}. Kaikki maskiparit käyttävät samoja N syötettä.
- Integral-testi kattaa vain yhden sanan sisäiset 8- ja 16-bittiset
  joukot (lo/hi). Ääriavaintesti mittaa bittikohtaisia vinoumia ja
  yhtäsuuruuksia, ei avaineroja eikä related-key-ominaisuuksia.
- MILP: sanatason abstraktio ilman bittitason todennäköisyyksiä
  (luku 1.6). Ei-optimaaliset (T/O) solut on merkitty eikä niistä
  raportoida arvoja. Taulun riittävyys (soundness) on tarkistettu vain
  otannalla (116 havaittua siirtymää), ei todistettu.
- Neuro: yksi arkkitehtuuri, yksi hyperparametrisarja, ei
  epookkivalintaa. GPU-laskenta ei ole bitilleen deterministinen.
- Rinnakkainen yöajo kuormitti konetta; se ei vaikuta tuloksiin, koska
  kaikki satunnaisuus on siemenestä johdettua.

## 3. Lokit

Hakemisto `cryptanalysis/v04_extra/logs/` (sha256 tiedostossa
`logs/SHA256SUMS`): `check_ref.txt`, `rank_<V>_R<R>.txt`
(+ `_flagged.txt` kaikista liputetuista eroista, V04_Y2 R = 3 ja V03 R = 4 xz-pakattuina `_flagged.txt.xz`, `.time`),
`linscan_Y2_R<R>.txt`, `integral.txt`, `keys.txt`, `keys_list.txt`,
`milp_selftest.txt`, `milp.txt`, `milp.jsonl`,
`milp_gen600_posthoc.{txt,jsonl}`, `neural_selftest.txt`, `neural.txt`,
`neural.jsonl`.
