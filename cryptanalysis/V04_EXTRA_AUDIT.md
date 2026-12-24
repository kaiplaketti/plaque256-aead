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

(Täydennetään ajojen jälkeen.)
