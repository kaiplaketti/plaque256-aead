# PLAQUE-256 v0.4.0 (V04_Y2): kierros 5–6, osa 2, esirekisteröinti

Kohde on lukittu V04_Y2 (`ref/plaque256_ref.py`) ja reititys `g2_best`.
Tiedostoihin `src/`, `paper/`, `CRYPTANALYSIS.md` ja `README.md` ei kosketa.
Tämä tiedosto ja harnessit committoidaan ennen täysiä ajoja. Tulokset
tulkitaan vain näillä säännöillä. Tulokset eivät ole turvallisuustodiste.

## Esitarkistus: V04_INV_ZEROSUM_REBOUND.md (työpuussa, ei committoitu, toisen istunnon)

1. P⁻¹:n SAC ja GF(2)-rank sulkeutuvat kohinaan R = 4:llä: 0 / 262 144
   SAC-ylitystä, ja 0 Pr = 1 -relaatiota R = 4:llä ja 5:llä.
2. Inside-out zero-sum, d = 16 rivin 0 sanassa a (bitit 0..15), T = 16–32:
   osittainen 5 kierroksen erotin 3+2 (36 syöte- ja 32 lähtöbittiä, ei
   samoja bittejä). 3+3, 4+2 ja 4+3 antavat 0 tasapainoista bittiä
   jommallakummalla puolella.
3. Rebound 2^-6-siirtymästä: rakenne näkyy 3–4 kierroksella, 5R (2+1+2)
   katkeaa eteenpäin, ja 6R ja 7R ovat puhtaita.

Päällekkäisyys: C2:n jakoa 3+3 ja d = 16 sanan a bitteihin 0..15 on jo
mitattu. Uutta on asettelun valinta pilotilla, d = 20 ja 24, jaot 3+4 ja
4+4, T = 32, oikea kierrosvakioiden kohdistus (sisä–ulko = P_R) sekä
bitti-0-pariteettinollasummat. Jaot 2+3, 3+2, 4+2 ja 4+3 jätetään pois,
koska ne on jo katettu.

## 0. Yhteiset määritelmät

- **Siemen** `0x20261225`, laskuripohjainen SplitMix64 kuten osassa 1.
  Virtatunnisteet ovat harnessien otsakkeissa. `rowtable.py`, `model_ext.py`
  ja `actmodel search` ovat deterministisiä.
- **Yhtäpitävyys** (`check_ref.py`, `logs/check_ref.txt`): permutaatio ja
  käänteispermutaatio R = 1..12 ref:iä vastaan (q1 ⊕ q2 = 0) ja 3 072
  edestakaista muunnosta. Kaikki kolme binääriä OK, 0 virhettä.
  `zerosum` tarkistaa lisäksi käynnistyessään, että sisä–ulko-rakenne
  toteuttaa ehdon Y = P_R(X) kaikilla käytetyillä jaoilla.
- **Build:** gcc 13.3.0, `-O3 -march=native -fopenmp`,
  `OMP_NUM_THREADS=14`, `nice -n 10`. Ajuri on `run_all.sh build | C1 | C2 | sums`.

## C1. Mahdottoman differentiaalin laajennus

**H1a.** R = 6:lle on sanatason mahdottomia differentiaaleja, kun syöte- ja
lähtöerot ovat yleisempiä tai rivisuodatus on tarkempi.

**H1b.** Osa R = 5:n (tai 6:n) mahdottomista differentiaaleista on
AEAD:n rate-osassa w0..w7.

**C1.1 Moottori 1** (`model_ext.py`): osan 1 luokka- ja bitti-0-malli
sellaisenaan (sääntöjä ei muutettu), mutta laajemmilla kuvioilla.
- **Syötteet (39 475):** osan 1 408 kuviota sekä kaikki N-kuviot, joissa on
  3..8 aktiivista sanaa. Näihin kuuluvat myös 4 kokonaista riviä.
- **Lähdöt:** samat 39 475 kuviota sekä 256 havaittavaa rate-kuviota, joissa
  w0..w7 ovat Z tai N mielivaltaisena osajoukkona (myös tyhjä) ja w8..w15
  ovat A.
- **Kierrokset:** R = 5, 6, 7 ja jakokohdat t = 1..R−1.

**C1.2 Moottori 2** (`rowtable.py`, `actmodel.c`): aktiivisuusjoukkomalli.
- **Rivitaulu T:** johdetaan deterministisesti haarauttamalla jokainen
  rivin välivaihe eteen- ja taaksepäin äänekkäillä aktiivisuussäännöillä,
  ja eteen- ja taaksepäin saadut taulut leikataan. Lisäksi käytetään
  bijektiosääntöä (out = 0 ⇔ in = 0).
- **Tila:** joukko mahdollisia 16-bittisiä aktiivisuusmaskeja (65 536
  bittiä). Kierros on tarkka relaatiokuva rivi kerrallaan, jonka jälkeen
  tulee reititys.
- **Mahdottomuus:** (p, q) on mahdoton R kierrokselle, jos q ∉ reach_R(p).
- **Haku:** syötteinä kaikki 39 203 maskia, joissa on 1..8 aktiivista sanaa,
  R = 5..8. Lähtöinä kaikki nollasta poikkeavat maskit.
- **Rate-analyysi:** syötteet maskin w0..w7 sisällä.
  - (i) Mahdottomat lähtömaskit w0..w7:n sisällä, kapasiteettiero 0.
  - (ii) Mahdottomat havaittavat rate-kuviot: tavu r (0..255) on mahdoton,
    jos mikään saavutettava maski ei projisioidu r:ään, kapasiteetti vapaa.
    r = 0 tarkoittaa rate-eroa 0.

**C1.3 Rivitaulun empiirinen tarkistus:** 15 nollasta poikkeavaa
syöteaktiivisuutta × 2^24 rivievaluointia. Eroja on neljää tyyppiä
vuorotellen (satunnainen, satunnainen, yksi bitti, 0x80000000), ja
kierrosvakiot ovat r = 0..11, j = 0..3. Hyväksymissääntö: 0 havaittua
lähtöaktiivisuutta T:n ulkopuolella.

**C1.4 Verifiointi** (10^6 paria jokaista kohdetta kohden; hyväksymissääntö
0 poikkeamaa; mutaatiokontrollin on liputettava 20 / 20):
- **Moottori 2:** valitaan kaikki syötekuviot, joilla on R = 6
  -ristiriitoja, sekä rate-rajoitetut R = 5 -syötteet (enintään 200
  kumpaakin, nousevassa maskijärjestyksessä).
  - Kunkin eteenpäin suunnattu tila F_t(p) tarkistetaan, t = ⌊R/2⌋.
  - Kunkin enintään 3 mahdotonta lähtöä q tarkistetaan taaksepäin
    (B_{R−t}(q); R = 5 -rate-kohteilla q ⊆ w0..w7), ja F:n ja B:n on oltava
    erilliset.
  - Päästä päähän tarkistetaan, ettei mikään pari osu reach_R(p):n
    ulkopuolelle.
  - Mutaatiokontrolli: 20 ensimmäisestä F-tilasta poistetaan useimmin
    havaittu maski.
- **Moottori 1:** kaikki ristiriitojen käyttämät keskitilat, kun t on
  ensimmäinen löydetty jakokohta. Päästä päähän enintään 2 000 kuviota
  suuntaa ja R:ää kohden. Mutaatiokontrolli: ensimmäinen Z muutetaan N:ksi
  20 tilassa.

Päästä päähän -tarkistuksen teho on vähäinen samasta syystä kuin osassa 1.

## C2. Rakenteellinen inside-out zero-sum (`zerosum.c`)

**H2.** Rivilinjattu d = 16, 20 tai 24 muuttujan kuutio keskitilassa antaa
nollasumman molemmille puolille R = 6, 7 tai 8:lla.

- **Rakenne:** syötepuoli X saadaan kääntämällä P_R:n Rb ensimmäistä
  kierrosta (r = R−1 .. R−Rb), ja lähtöpuoli on Y = P_R(X).
- **Jaot:** (2,2) on positiivinen kontrolli. Testatut ovat (3,3), (3,4) ja
  (4,4).
- **Asettelu:** rivissä 0 on 12 ehdokasta (yksi sana lo/hi kaikille
  neljälle sanalle sekä ab-lo, ab-hi, cd-lo, cd-hi). Pilotti (T = 8,
  oma virta) laskee kullekin d:lle syötepuolen tasapainoiset bitit
  3 käänteiskierroksen jälkeen ja lähtöpuolen tasapainoiset bitit
  3 eteenpäin suunnatun kierroksen jälkeen. Valinta: suurin min(back3, fwd3),
  sitten suurin summa, sitten pienin indeksi.
- **Pääajo:** T = 32 vakiota valitulla asettelulla. Mitataan:
  - tasapainoiset bitit (summa 0 kaikilla 32 vakiolla) puolta kohden;
  - kokonaan nollaksi summautuvat sanat;
  - bitti-0-pariteetit, eli 32 × 16 -matriisin ytimen dimensio.
- **Kynnykset** (α = 0,01 per perhe):
  - Bitit: perhe 3 d × 3 jakoa × 2 puolta × 512 = 9 216, nolla-odotus
    2^-32 bittiä kohden (yhteensä 2,1 · 10⁻⁶). Liputus, jos ≥ 1 bitti.
  - Pariteetti: perhe 18 puolta, nolla-todennäköisyys 1,53 · 10⁻⁵ puolta
    kohden. Liputus, jos ytimen dimensio on ≥ 1.
  - Varsinainen zero-sum-erotin edellyttää liputusta molemmilla puolilla.
- **Kontrollin odotus:** (2,2) antaa tasapainoisia bittejä ainakin toisella
  puolella (vrt. raportin 2+2: syötepuolella 274 ja lähtöpuolella 32
  bittiä).

## Kehitysajot ennen committia (avoimuus)

- `rowtable.py` (deterministinen) ja `actmodel rowcheck` otoksilla 2^16
  ja 2^18: 0 rikkomusta. Satunnaiseroilla tarkistus oli heikko, joten
  lisäsin yksi bitti- ja MSB-erotyypit ennen committia.
- **Koetin:** reach-joukkojen koot syvyyksillä 1..4 maskeille 0001, 00f0 ja
  0303. Syvyydellä 4 joukkoon kuului 65 045 / 65 049 / 65 529 maskia,
  eli kaikkia 65 535:tä ei saavutettu. R ≥ 5 -hakua ei ajettu.
- **Moottori 1:** `SMOKE=1 model_ext.py … 4` (vain osan 1 kuviot, R = 4)
  toisti osan 1 tuloksen 34 216. `idverify2 states / --mutate / e2e`
  savutestispesifikaatiolla: 0 poikkeamaa 954 tilassa, mutaatiot 20 / 20
  kiinni ja päästä päähän 0 osumaa.
- `zerosum`: vain `thresholds`- ja `--dump`-tila.
