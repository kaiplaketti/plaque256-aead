# PLAQUE-256 v0.4.0 (V04_Y2): kierros 5–6, osa 2, raportti

Kohde on lukittu V04_Y2 ja reititys `g2_best`. Säännöt ovat tiedostossa
`PREREG.md`, jossa on myös V04_INV_ZEROSUM_REBOUND.md:n kolmen rivin
yhteenveto. **Tämä ei ole turvallisuustodiste.**

| | commit |
|---|---|
| Esirekisteröinti ja harnessit | `2b84306f3758fb2e76fd2cb83aac6c986343d0a8` |
| Ajot C1 ja C2 (`logs/commit_*.txt`) | sama `2b84306` |
| Tulokset ja tämä raportti | seuraava commit `2b84306`:n jälkeen haarassa `v0.4-dev` |

Ennen ajoja `check_ref.py` oli OK kaikille kolmelle binäärille: permutaatio
ja käänteispermutaatio R = 1..12 (q1 ⊕ q2 = 0) ja 3 072 edestakaista
muunnosta, 0 virhettä.

## 1. Esirekisteröidyt tulokset

### 1.1 C1: mahdottomat differentiaalit

| R | moottori 1 (luokka + bitti 0, 39 474 → 39 730 kuviota) | moottori 2 (aktiivisuusjoukot, 39 202 syötettä × kaikki lähdöt) |
|--:|---|---|
| 5 | 2 268 paria: osan 1 1 692 sekä 576 uutta, joissa syötteessä on 3–5 sanaa; lähtö aina 1 sana | 372 paria, 118 syötettä (painot 1: 16, 2: 38, 3: 40, 4: 20, 5: 4) |
| 6 | **0** | **0** |
| 7 | **0** | **0** |
| 8 | – | **0** |

- **R = 6:lle ei löytynyt yhtään mahdotonta differentiaalia** kummallakaan
  moottorilla, eikä myöskään 3–8 sanan tai kokonaisen rivin eroilla.
  Moottorissa 2 kaikkien 39 202 syötteen reach-joukko kattaa kaikki 65 535
  nollasta poikkeavaa maskia viimeistään 6 kierroksella (saturaatiosyvyys
  4: 16 389, 5: 22 695, 6: 118).
- **Rivitaulu (C1.3):** 15 syöteaktiivisuutta × 2^24 evaluointia,
  **0 rikkomusta**.
- **AEAD-rate (H1b):**
  - Moottori 1: 360 R = 5 -paria, joissa sekä syöte että lähtö ovat
    w0..w7:ssä ja kapasiteettiero on 0 molemmissa päissä.
  - Moottori 2: 30 syötettä ja 48 tällaista paria.
  - **Havaittavia rate-kuvioita ei ole 0 kummallakaan moottorilla.** Kun
    lähdön kapasiteetti w8..w15 on vapaa (hyökkääjä ei näe sitä), mikään
    rate-erokuvio, ei edes rate-ero 0, ei ole mahdoton R = 5:llä.
    Ominaisuus ei siis kytkeydy step(0x71)/step(0x76)-rajapintaan
    havaittavana erottimena, ja moodi käyttää lisäksi 8 kierrosta.
- **Verifiointi (C1.4):**
  - Moottori 2: 30 eteenpäin suunnattua tilaa, 48 taaksepäin suunnattua
    tilaa ja 30 päästä päähän -tarkistusta (R = 5 -rate-kohteet; R = 6:lla
    ei ollut kohteita), kukin 10^6 paria: **0 poikkeamaa**.
    Mutaatiokontrolli liputti 20 / 20.
  - Moottori 1: 254 keskitilaa × 10^6 paria: **0 poikkeamaa**.
    Mutaatiokontrolli liputti 20 / 20. Päästä päähän 230 + 24 kuviota
    × 10^6 paria: 0 osumaa (vähäinen teho, PREREG).

### 1.2 C2: inside-out zero-sum (T = 32)

Pilotti valitsi asettelut d = 16: `d-lo`, d = 20: `c-hi` ja d = 24: `ab-hi`.

| d | jako | tasapainoiset bitit syöte / lähtö | nollasanat syöte / lähtö | bitti-0-ydin syöte / lähtö |
|--:|---|---|---|---|
| 16 | 2+2 (kontrolli) | 250 / 32 | 7 / 1 | 8 / 1 |
| 16 | 3+3 | 32 / **0** | 1 / 0 | 1 / 0 |
| 16 | 3+4 | 32 / **0** | 1 / 0 | 1 / 0 |
| 16 | 4+4 | 0 / 0 | 0 / 0 | 0 / 0 |
| 20 | 2+2 (kontrolli) | 184 / 32 | 5 / 1 | 6 / 1 |
| 20 | 3+3 | 14 / **0** | 0 / 0 | 1 / 0 |
| 20 | 3+4 | 14 / **0** | 0 / 0 | 1 / 0 |
| 20 | 4+4 | 0 / 0 | 0 / 0 | 0 / 0 |
| 24 | 2+2 (kontrolli) | 325 / 183 | 9 / 5 | 12 / 6 |
| 24 | 3+3 | 46 / **0** | 1 / 0 | 3 / 0 |
| 24 | 3+4 | 48 / **0** | 1 / 0 | 3 / 0 |
| 24 | 4+4 | 0 / 0 | 0 / 0 | 0 / 0 |

- Esirekisteröidyllä puolikohtaisella säännöllä jaot 3+3 ja 3+4 liputtuvat
  syötepuolella jokaisella d:llä (12 liputusta). Lähtöpuolella ei ole
  yhtään tasapainoista bittiä, nollasanaa tai bitti-0-relaatiota, kun
  Rf ≥ 3. Keskimääräinen nollabittien määrä rakennetta kohden on
  254–259 (nolla-odotus 256).
- **Kaksipuolista zero-sum-erotinta (H2) ei ole millään 6–8 kierroksen
  jaolla.** Syötepuolen liputus kuvaa vain 3 käänteiskierroksen tunnettua
  hidasta diffuusiota (vrt. V04_INV_ZEROSUM_REBOUND 3+2). Yksipuolinen
  nollasumma ei ole erotin, koska mikä tahansa affiini syötejoukko antaa
  sellaisen.
- 4+4: kaikki mittarit ovat 0. Positiivinen kontrolli 2+2 toimii
  jokaisella d:llä molemmilla puolilla.

## 2. Jälkikäteinen kuvailu (ei uusia testejä)

- **Moottorien vertailu:** jokainen moottorin 1 R = 5 -ristiriita, jonka
  kuviot ovat pelkkiä Z/N-kuvioita (372 kpl), on mahdoton myös moottorissa 2,
  eikä moottori 2 löytänyt muita. Tarkempi rivisuodatus ei siis tuonut
  uutta. Moottorin 1 loput 1 896 ristiriitaa tulevat tarkoista M- ja
  L-tyypeistä.
- **Osan 1 1 692 ristiriitaa:** 630:ssa syöte on rate-osassa, 846:ssa lähtö
  on rate-osassa, ja 315:ssä molemmat, kun kapasiteettiero on 0.
- **Pilotti:** asettelu `a-lo`, jota V04_INV_ZEROSUM_REBOUND käytti, sai
  d = 16:lla arvot back3 = 52 ja fwd3 = 2, ja valittu `d-lo` arvot 35 ja 4.
  Eteenpäin suunnattu aste kasvaa nopeasti kaikilla asetteluilla.

## 3. Rajoitteet ja poikkeamat

- **Kirjoitusvirhe PREREG.md:ssä:** 1..8 sanan maskeja on 39 202, ei 39 203.
  Ajo käytti oikeaa joukkoa.
- **Mallien rajat.** Molemmat mallit ovat konservatiivisia sanatason
  malleja (tieto katoaa A/aktiivinen-tilassa). 0 ristiriitaa R ≥ 6:lla
  koskee vain näitä malleja ja kuvioita. Bittitason, modulaarieroihin
  perustuvia tai SAT/MILP-pohjaisia mahdottomia differentiaaleja ei
  tutkittu.
- **Rate-analyysi** on permutaatiotasolla. Sitä ei mallinnettu paketin
  stepeillä ja merkeillä, eikä 8 kierroksen moodissa ole R = 5
  -kutsuja.
- **C2** kattaa vain rivin 0 asettelut, pilotin valitseman asettelun
  kullekin d:lle ja d ≤ 24. Suurempia kuutioita ja usean rivin kuutioita
  ei kokeiltu. Pilotin T = 8 on pieni, joten valinta on heuristinen.
- **Päällekkäisyys** V04_INV_ZEROSUM_REBOUND.md:n kanssa: d = 16, 3+3 on
  toisto eri asettelulla (tulos sama: lähtöpuolella 0).

## 4. Lokit ja SHA-256

Kaikki lokit ovat tiedostossa `logs/SHA256SUMS`
(`cd cryptanalysis/v04_round56_part2/logs && sha256sum -c SHA256SUMS`).
Keskeiset:

```
9beaf6814b65530dcaf63b9934d79df0ce0ff4cddb7e508ff8ba8d19da39edaa  C1_engine1_search.txt
1c19700daa2b546267105e8df77a54a26365413411d96f9c3acf774005213019  C1_engine1_spec.txt.xz
ce894467a7fc9985a7a60e94d7d53c1096774a64500a1b55d9eda160e768bf29  C1_engine1_states.txt
10c6a6f606025b938c2dd6d1ea0ac7516ab5a517c79805af4ac3e30e5b5320f0  C1_engine1_mutation.txt
fec13e395a4b376045cf078f524c8637b4fe6c72172b90cfe522f35dd509b5c0  C1_engine1_e2e.txt
6f3f9994aed60d16362e65a71db5c4ad4dfc48bf6b69f9eb3117e098a264db71  C1_rowtable.txt
09c9f4fa1a5f03002a8ef495b7f8a87a14a019dc9f9335559ffa00a87b5ae768  C1_rowcheck.txt
a80d8544634a2e46db2f2577db23be65da508ed0f4033f7046534948331f8a5e  C1_engine2_search.txt
d5115133fc9fdfbc82585b77b5f66d6a5ecaf0263aedb62eabf7530b9498155d  C1_engine2_verify.txt
3053217b2dbc7d930d432b6fc54cb688285b9873b6bbd357517889d7e725dc90  C2_pilot.txt
8ff237d77b9e234022792232112f23dc912eb013d3fedf334d8bcf74debfe3e9  C2_main_d16.txt
a30d39edb1a2e069c0776fffdae8f4475ab52762b5f59e1d136b157ee74aef87  C2_main_d20.txt
fe30fb237fdc6221ce27cbf3f0f2252844f64993d0834dc6a6a58c8b277377ae  C2_main_d24.txt
922698c63e6b74306387e1924fbcc3fa5348759a2b88552015ab5b9d30ecb055  check_ref.txt
```

Toisto: `bash cryptanalysis/v04_round56_part2/run_all.sh build && … C1 && … C2 && … sums`.
