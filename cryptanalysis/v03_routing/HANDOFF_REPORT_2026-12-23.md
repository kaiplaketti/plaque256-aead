# PLAQUE-256 v0.3 – reititysanalyysi, toimeksiannon raportti (2026-12-23)

Tämä raportti ei sisällä turvallisuusväitteitä eikä valitse finalistia. Luvut koskevat vain testattuja reitityksiä ilmoitetuilla otoskooilla ja siemenillä. v0.2.0:aa ja ePrint-julkaisua ei ole muutettu.

Raakaluvut ovat hakemistossa `cryptanalysis/v03_routing/logs/handoff/`:
- `summary.json`: tämän raportin taulukot koneluettavassa muodossa
- `t5.jsonl`, `t1.jsonl`, `t4.jsonl`, `t2_2e8.jsonl`, `t3.json`, `p3_msbweight.jsonl`, `anchors.jsonl` ja `phase0.json`: jokainen ajo erikseen, mukana komento, git HEAD, ytimen ja ajurin sha256, N, siemen, ajoaika ja raakaluvut.

## 1. Virheet, rajoitteet ja ei-ajetut kohdat (lue ensin)

### 1.1 Virheet ja korjaukset

1. **Toimeksiannon T3-oletus oli väärä.** Ryhmän 4 solu (15,11,w) ei osu kaikilla 16 w:llä. Osumia on 14 kvartetissa, ja jokaisessa osuu tasan 13 sanaa: w = 0–11 ja 14. Sanat 12, 13 ja 15 eivät palaa yhdessäkään kvartetissa, ja ne ovat delta-sanan (15) rivillä. Aiempi loki `followup2_topcells.jsonl` listasi vain kymmenen ylintä solua.
2. **Osumamääritelmä oli muutettu commitoimatta.** Commitissa 7a56a27 `gpu/kernels.cu` ja `src/boom.py` laskivat osuman ehdolla `q1[w]^q2[w] == 0x80000000`. Työpuussa ehto oli `== 0`, ja sillä aiemmat lokit toistuvat täsmälleen. Commitoin työpuun ehdon (commit e880435). Kummassakaan määritelmässä delta-sanan solu (w = wd) ei ole klassinen boomerang-paluu, koska sen pitäisi palata erona delta. Molemmissa ideaali on 2⁻³² solua kohden.
3. **Vanha ankkuri poistettiin omistajan päätöksellä.** Ankkuri 2 446 tuli toisesta harnessista (muistio 30.5), jota ei ole tässä repossa. Omistaja hyväksyi 2026-12-23 uuden P5-ankkurin tälle repolle:
   - N = 2e4, siemenet 101 / 102 / 103: 2 501 / 2 599 / 2 474
   - N = 2e7, siemen 201: 2 504 567.

   Muistion kohdan 15.4 väli 2 480–2 530 ei täyty siemenillä 102 ja 103. Aiempi väli on ilmeisesti mitattu eri harnessilla.

### 1.2 Rajoitteet

1. **Aiempia ajoskriptejä ei ole repossa.** Puuttuvat ainakin lokien `final_*`, `followup2_*` ja `protocol_*` tuottajat sekä muistion polut `~/workspace/v03-cpu/` ja `~/workspace/proactivity/`. Kirjoitin omat skriptit ja ytimen `gpu/handoff_kernels.cu`. Se kopioi kierrosfunktiot, RNG-vedon ja osumatestin muuttamattomina ja lisää kaksi asiaa: aloitusoffsetin (pilkkominen) ja kvartettien multiplisiteettitallennuksen.
   - Uusi ydin antaa solu solulta saman tuloksen kuin `kernels.cu` (MSB) ja `bit_kernels.cu` (satunnaisbitti ja kiinteät bitit). Tarkistus tehtiin kaikilla viidellä reitityksellä r4:llä ja r5:llä (N = 2e5).
   - Pilkottu ajo on identtinen pilkkomattoman kanssa.
   - CPU-harness `cpu_boom` antaa identtisen taulukon (`phase0.json`).
   - Aiemmat N = 2e7 -luvut toistuivat täsmälleen.
2. **Satunnaiskontrollit (T4) ovat erittäin heikkoja.** Kolme satunnaista kelvollista permutaatiota valittiin ennen ajoja kiinteällä säännöllä (kohta 3.4). Niiden aggregaatit ovat 3,7e7–4,3e8, ja suurin solu on 2e6/2e6. Nabla-bitin 4 kysymys ei ole niistä tulkittavissa (kohta 5.4). En vaihtanut kontrolleja tulosten jälkeen. Muutosehdotus on kohdassa 7.
3. **Provenienssi.**
   - T5, T1, T4 ja T2 ajettiin yhtenä jonona, joka käynnistettiin ennen committeja. Lokeissa `git_head` on siksi 7a56a27 ja likainen työpuu. Lokeihin tallennetut sha256-tiivisteet ovat kuitenkin samat kuin commitin f30671b tiedostoissa `gpu/handoff_kernels.cu` (7fd98c4d…) ja `src/handoff.py` (240a8886…).
   - Jonon muita tiedostoja (`handoff_queue.py`, `screen.py`, `regroup_s4.py`, `ref.py`) ei muutettu ajon aikana. Työpuu oli puhdas committien jälkeen.
   - Vaihe 0, ankkurit (`anchor_head`) ja T3 ajettiin uudelleen commitista 7817b43 puhtaalla työpuulla. Tulokset olivat identtiset (T3: `cmp` sama).
   - P3 ajettiin commitista f30671b puhtaalla työpuulla.
4. **Siemenpolitiikka.** T1:n siemenet ovat toimeksiannon mukaiset (201–203, N = 2e6), eivät seulontasiemenet 0x5EED…1463–1465. Siksi id0:n mediaani on 38 eikä 15. Sama ilmiö näkyy muistion osion 32 "voittajan kirouksessa".
5. **T4:n kvartettitallenteet poistettiin commitoidusta lokista.** Satunnaiskontrollit täyttivät m ≥ 8 -tallennepuskurin (enintään 2²⁰ per ajo), jolloin T4-loki kasvoi 1,6 Gt:n kokoiseksi. Commitoitu `t4.jsonl` sisältää kaikki luvut, mutta `records`-kenttä on tyhjä; poistettujen tallenteiden määrä on kentässä `records_dropped_from_this_file`. T4 ei käytä tallenteita. Täysi tiedosto `t4_full_with_records.jsonl` on vain paikallisesti, ei gitissä, ja sen voi tuottaa uudelleen commitoidulla koodilla.
6. **Solujen merkitsevyys.** `n_significant` käyttää Poisson- ja Bonferroni-sääntöä (`screen.analyze`). Osumat ovat ryppäisiä (muistio 2.2), joten luku on vain suuntaa antava.

### 1.3 Tila

| Kohta | Tila |
|---|---|
| 0a lähdekoodi ja määritelmät | AJETTU |
| 0b pi_tab-lähteet | AJETTU |
| 0c ankkurit | AJETTU (uusi P5-ankkuri, kohta 1.1.3) |
| T1 orbit-taulukot | AJETTU |
| T2 r5, N = 2e8 | AJETTU |
| T2 r5, N = 2e9 | EI AJETTU: omistajan ehto ei täyttynyt (kohta 6) |
| T3 paluusanasolu ja rotaatioindeksit | AJETTU |
| T4 bittimarginaalit | AJETTU; satunnaiskontrollit eivät ole tulkittavissa (kohta 1.2.2) |
| T5 r4 / r5, N = 2e7 | AJETTU |
| P3 MSB-painotesti | AJETTU (omistajan lisäpyyntö) |
| J3 vakioiden robustisuus, yksittäinen jäsen × 8 vakiotapausta (g2_best, id0) | AJETTU (lisäpyyntö 2026-12-23, kohta 12) |
| Vaihe 3: init-ablaatio K1/K2 ja related-key-diagnostiikka K3 | AJETTU g2_best:lle ja kontrolliksi currentille (kohta 17). Portin 4.5 syklihinta EI AJETTU. |
| Vaihe 2: final-kokeet F1 ja F2 (tagisanat w8..w15) | AJETTU g2_best:lle ja kontrolliksi currentille (kohta 16). D/F3 ja HW2-erot EI AJETTU. |
| **Lukittu v0.3-reititys** | g2_best `7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9`, omistajan päätös 2026-12-23 (kohta 15) |
| T3:n ennalta kirjattu i2 = 0 -testi (H1–H3) | AJETTU (lisäpyyntö 2026-12-23, kohta 14) |
| PractRand r4 4 GiB (portti P2) | AJETTU uudella, repoon sidotulla koe164 perm -määritelmällä g2_best:lle, id0:lle ja kontrolliksi nykyiselle reititykselle (kohta 13). Määritelmä ei ole suoraan vertailukelpoinen aiempiin `logs/practrand_r4/`-lokeihin. Ryhmää 4 ei ajettu. |
| r5:n satunnaisbitti N = 2e7 (portin P1 toinen puolisko) | AJETTU osana T5:tä |
| Korjattu sanatason MILP {0, M, G}, R = 1..8 | AJETTU g2_best:lle ja currentille (kohta 18); bittitason malli EI AJETTU |

## 2. Commitit (haara v0.3-dev)

| Commit | Sisältö |
|---|---|
| e880435 | osumamääritelmä `q1[w]^q2[w] == 0` (`kernels.cu`, `boom.py`) |
| f51bbc1 | aiemman agentin commitoimattomat lähteet ja lokit, joita ajot käyttävät, muuttamattomina: `screen.py`, `regroup_s4.py`, `cpu_boom.c`, `bit_kernels.cu` ja pi_tab-lähdelokit |
| f30671b | ajurit: `handoff.py`, `handoff_kernels.cu`, `handoff_queue.py`, `handoff_phase0.py`, `handoff_t3.py`, `handoff_report.py`, `handoff_msbweight.py` |
| 7817b43 | T2:n 2e9-ehto (`t2_condition`) kirjattuna ennen 2e8-tulosten lukemista; P3 mukaan yhteenvetoon |
| 57c2c09 | J3: `gpu/handoff_const_kernels.cu` (T-taulu ja rc-pohja parametreina) ja `src/handoff_j3.py` |
| 00cf8ed | Vaihe 3: `gpu/init_kernels.cu` ja `src/init_prereg.py` (K1–K3, portit 4.3–4.5 `PREREG`:ssä ennen ajoja) |
| 9b62fea | Vaihe 2: `gpu/final_kernels.cu` ja `src/final_prereg.py` (F1/F2, kynnykset ja R_noise-säännöt `PREREG`:ssä ennen ajoja) |
| 61d0363 | T3 i2 = 0 -testi: ennusteet ja päätössäännöt (`PREREG`), `gpu/t3_i2_kernels.cu`, `src/t3_i2_prereg.py` |
| 788e160 | korjaus: argumentin nimitörmäys tarkistusskriptissä (ennen yhtään ajoa) |
| faea226 | Sanatason MILP: `src/v03_realistic_milp.py` (b913db8:n skripti neljällä korjauksella) |
| bb5601c | P2: `src/practrand_stream.c` (koe164 perm -tila, pi_tab- ja kierroslukuparametrit) ja `src/practrand_run.py` (tarkistus ja ajo) |

Laitteisto: NVIDIA GeForce RTX 3060 Laptop (6 GB), WSL2, 16 CPU-säiettä. Python on `~/.venvs/cuda-backends/bin/python` (cupy 14.2.0).

Komennot (repojuuresta, `PY=~/.venvs/cuda-backends/bin/python`):

```
$PY cryptanalysis/v03_routing/src/handoff_phase0.py <cpu_boom-binääri>                      # vaihe 0
$PY cryptanalysis/v03_routing/src/handoff.py table --tag anchor_head --name current --mode msb \
    --rounds 4 --N 2e4 --seeds 101,102,103 --out logs/handoff/anchors.jsonl                  # ankkuri
$PY cryptanalysis/v03_routing/src/handoff.py table --tag anchor_head --name current --mode msb \
    --rounds 4 --N 2e7 --seeds 201 --out logs/handoff/anchors.jsonl                          # ankkuri
$PY cryptanalysis/v03_routing/src/handoff_queue.py t5 t1 t4 t2_2e8                           # T5, T1, T4, T2
$PY cryptanalysis/v03_routing/src/handoff_t3.py 2000                                         # T3
$PY cryptanalysis/v03_routing/src/handoff_msbweight.py 2e6 201                               # P3
python3 cryptanalysis/v03_routing/src/handoff_report.py                                      # summary.json
```

## 3. Vaihe 0: lähdekoodivahvistus

### 3.1 Määritelmät lähteestä
- **Lähdetiedostot:** `src/plaque256_perm.c` (v0.2.0), `cryptanalysis/v03_routing/src/ref.py`, `src/cpu_boom.c` ja `gpu/kernels.cu`. Kaikissa neljässä on sama kierrosfunktio.
- **phi** = 0x9E3779B9.
- **T_TAB** = {0x077cb531, 0xfb98b520, 0xa360ae4f, 0x65a9f710, 0x98f95da0, 0x72df5310, 0xef89aca0, 0x05193adf}, indeksointi T_TAB[r & 7].
- **rc ja k:** rc = 65 + 4r + j, ja k = T_TAB[r&7] + phi·rc.
- **Kierrokset:** r = R−1 … 0 laskevassa järjestyksessä. Paluu purkaa järjestyksessä r = 0 … R−1.
- **Tilan asettelu:** 16 sanaa, rivi j = sanat 4j…4j+3 = (p0, p1, p2, p3). Toimeksiannon kaava a' = a ^ d ^ rc; b' = b + ROR(k + a' + d, i(a')); c' = c ^ b'; d' = d ^ ROR(k + c' + a', i(c')), i(x) = ((x ^ rc)·phi mod 2³²) >> 27 vastaa koodia.
- **Reititys:** kerran kierroksen lopussa muodossa `new[i] = old[pi_tab[i]]`. Nykyisen reitityksen kaava on pi_tab[4j+h] = 4·((j+h) mod 4) + (h+1) mod 4. Se on sama kuin `plaque256_perm.c`:n kaksi kahdeksan alkion sykliä.
- **Harnessin solu:** (wd, wn, w), 16×16×16 = 4 096 solua. Näytteelle p1 (splitmix64-laskuri, base = seed ^ wd≪20 ^ wn≪8) muodostetaan p2 = p1 ^ δ(wd). Molemmat ajetaan eteenpäin R kierrosta, kumpaankin lisätään ∇(wn), ja tulokset puretaan takaisin. Osuma on q1[w] ^ q2[w] == 0.
  - MSB-tilassa δ = ∇ = 0x80000000.
  - Satunnaisbittitilassa δ ja ∇ ovat yksittäisiä bittejä, jotka arvotaan jokaiselle näytteelle erikseen (`bit_kernels.cu`, `boomerang_randbits`).
- **Aggregaatti:** raakaosumien summa kaikkien 4 096 solun yli, ei ylimääräisten osumien summa. Ideaali on 4096·N/2³²: noin 19,1, kun N = 2e7, ja noin 190,7, kun N = 2e8.
- **Multiplisiteetti m:** kvartetin palaavien sanojen määrä. "≥ 8 sanan klusteri" tarkoittaa kvartettia, jolla m ≥ 8.

### 3.2 Tarkistukset (`phase0.json`, commit 7817b43, puhdas työpuu)

| Tarkistus | Tulos |
|---|---|
| `ref.py` == C `map119` (1 000 satunnaista tilaa, R = 1…12) | kaikki läpi |
| Round-trip inverse(forward) kaikilla viidellä reitityksellä, R = 4 ja 5 | läpi |
| Kelpoisuus: permutaatio, kertaluku 8, P⁴ = puolten vaihto, rivit leviävät | kaikki viisi läpi |
| Uusi ydin == vanhat ytimet (MSB, satunnaisbitti, kiinteät bitit 31/4), pilkottu == pilkkomaton | 30/30 läpi |
| GPU == CPU `cpu_boom`, nykyinen, r4, N = 2e4, siemenet 101–103 | identtiset taulukot |

### 3.3 pi_tab-taulukot lähteestä

| Nimi | pi_tab | Lähde | Vastaa muistiota |
|---|---|---|---|
| nykyinen | `1,6,11,12,5,10,15,0,9,14,3,4,13,2,7,8` | `plaque256_perm.c` (syklit) == `ref.pi_tab_current()` | kyllä (muistio 1) |
| id0 | `11,2,12,5,15,6,0,9,3,10,4,13,7,14,8,1` | `logs/top40_s4_canonical.json["id0"]` | muistiossa ei vahvistettua taulukkoa (29: "TARKISTAMATON") |
| ryhmä 2 paras | `7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9` | `logs/final_n2e7.jsonl` (g2_best); ryhmän pienin mediaani 38 lokissa `protocol_robust_g2.jsonl` (sääntö: mediaani → max → leksikografinen järjestys) | kyllä |
| ryhmä 4 | `7,10,12,1,11,14,0,5,15,2,4,9,3,6,8,13` | `logs/followup2_g4_orbit.json["rep"]` == `final_n2e7_g4.jsonl` | kyllä |
| ehdokas 1 | `3,10,5,15,1,4,8,14,11,2,13,7,9,12,0,6` | `ref.PI_CAND1` | – |

### 3.4 Ankkurit (`anchors.jsonl`)

| N | Siemen | Aggregaatti | Max solu | Odotus |
|---|---|---|---|---|
| 2e4 | 101 / 102 / 103 | 2 501 / 2 599 / 2 474 | 650 / 680 / 645 | noin 2 500 |
| 2e7 | 201 | 2 504 567 | 626 617 (14,0,6) | 2 504 567: täsmää |

T4:n satunnaiskontrollit valittiin ennen ajoja. Lähteenä ovat tiedoston `logs/valid_classes.json` edustajat, jotka läpäisevät `is_valid`-tarkistuksen. Viiden testatun reitityksen S4-orbitit jätettiin pois, jolloin poolissa oli 20 664 edustajaa. Valinta tehtiin `random.Random(20261223).sample(pool, 3)`:
- rand0 = `14,7,11,0,5,1,10,12,6,15,3,8,13,9,2,4`
- rand1 = `13,11,15,6,9,10,12,0,5,3,7,14,1,2,4,8`
- rand2 = `2,6,11,5,7,0,12,1,10,14,3,13,15,8,4,9`.

## 4. T5: r4 ja r5, N = 2e7, siemenet 201–203

Ideaaliaggregaatti on noin 19,1. Ajoaika on 14–19 s per siemen. "Aiempi" tarkoittaa toimeksiannon kohdan 5 mediaania. Yksikään luku ei poikkea aiemmasta yli 15 %: kaikki toistuvat täsmälleen samoilla siemenillä.

| Reititys | Tila | r | Siemen 201 / 202 / 203 | Mediaani | Aiempi | Poikkeama | Max solu | ≥8-klusterit |
|---|---|---:|---|---:|---:|---:|---|---|
| id0 | msb | 4 | 276 / 268 / 220 | 268 | 268 | +0.0 % | 14 / 13 / 9 | 0 / 0 / 0 |
| id0 | randbits | 4 | 145 / 178 / 160 | 160 | 160 | +0.0 % | 5 / 9 / 8 | 0 / 0 / 0 |
| id0 | msb | 5 | 15 / 18 / 14 | 15 | 15 | +0.0 % | 1 / 2 / 1 | 0 / 0 / 0 |
| id0 | randbits | 5 | 26 / 14 / 21 | 21 | – | – | 1 / 1 / 1 | 0 / 0 / 0 |
| g2_best | msb | 4 | 435 / 474 / 476 | 474 | 474 | +0.0 % | 19 / 25 / 20 | 0 / 0 / 0 |
| g2_best | randbits | 4 | 65 / 54 / 70 | 65 | 65 | +0.0 % | 6 / 5 / 6 | 0 / 0 / 0 |
| g2_best | msb | 5 | 13 / 18 / 22 | 18 | 18 | +0.0 % | 1 / 1 / 1 | 0 / 0 / 0 |
| g2_best | randbits | 5 | 21 / 19 / 19 | 19 | – | – | 1 / 1 / 1 | 0 / 0 / 0 |
| g4 | msb | 4 | 608 / 581 / 637 | 608 | 608 | +0.0 % | 14 / 14 / 17 | 40 / 41 / 44 |
| g4 | randbits | 4 | 16 / 28 / 57 | 28 | 28 | +0.0 % | 1 / 2 / 2 | 0 / 0 / 2 |
| g4 | msb | 5 | 26 / 14 / 17 | 17 | 17 | +0.0 % | 1 / 1 / 1 | 0 / 0 / 0 |
| g4 | randbits | 5 | 25 / 20 / 12 | 20 | – | – | 2 / 1 / 1 | 0 / 0 / 0 |
| cand1 | msb | 4 | 1 113 / 1 162 / 1 305 | 1 162 | 1 162 | +0.0 % | 31 / 29 / 25 | 32 / 38 / 51 |
| cand1 | randbits | 4 | 2 101 / 2 037 / 2 063 | 2 063 | 2 063 | +0.0 % | 66 / 69 / 65 | 0 / 0 / 1 |
| cand1 | msb | 5 | 17 / 22 / 22 | 22 | 22 | +0.0 % | 1 / 1 / 1 | 0 / 0 / 0 |
| cand1 | randbits | 5 | 24 / 15 / 21 | 21 | – | – | 1 / 1 / 1 | 0 / 0 / 0 |
| current | msb | 4 | 2 504 567 / 2 503 265 / 2 506 278 | 2 504 567 | 2 504 567 | +0.0 % | 626617 / 625521 / 627054 | 0 / 0 / 0 |
| current | randbits | 4 | 7 843 / 7 682 / 7 738 | 7 738 | 7 738 | +0.0 % | 1487 / 1461 / 1463 | 0 / 0 / 0 |
| current | msb | 5 | 15 / 24 / 17 | 17 | 17 | +0.0 % | 1 / 1 / 1 | 0 / 0 / 0 |
| current | randbits | 5 | 16 / 19 / 11 | 16 | – | – | 1 / 1 / 1 | 0 / 0 / 0 |

Havaintoja:
- **r5:llä** kaikki aggregaatit ovat välillä 11–26, suurin solu on 1–2, eikä ≥ 8 sanan klustereita ole.
- **r4, MSB:** ≥ 8 sanan klustereita on vain ryhmällä 4 (40–44) ja ehdokas 1:llä (32–51). Kaikissa niiden tallennetuissa ≥ 8 kvartetissa m on 13 tai 14 (kohta 7, T3).
- **r4, satunnaisbitti:** ≥ 8 sanan klustereita on ryhmällä 4 (0 / 0 / 2) ja ehdokas 1:llä (0 / 0 / 1).

## 5. T1: orbitit (id0 ja ryhmän 2 paras), N = 2e6, r4, MSB, siemenet 201–203

**Orbitin muodostus:** sovelletaan kaavaa `regroup_s4.orbit_r1_pi_r2`, eli {R1 ∘ pi ∘ R2 : R1, R2 ∈ S4}, missä R(4j+h) = 4σ(j) + h. Tämä antaa 144 kuvaa. Mukaan otetaan jäsenet, jotka läpäisevät `is_valid`-tarkistuksen. Molemmilla orbiteilla kelvollisia jäseniä on 16, ja joukot ovat samat kuin aiemmissa lokeissa `best_s4_orbit.json` ja `protocol_g2_orbit.json`.

**Sarakekuvauksen tyyppi:** kaikki 32 jäsentä ovat sarakesäilyttäviä, ja lähdesarakkeet ovat (3,2,0,1). Kullakin kohdesarakkeella h rivikartta σ_h on joko kierto R+t (j → j+t; id = R+0) tai peilaus Sa (j → a − j). Tyyppisarakkeessa R tarkoittaa kiertoa ja S peilausta. Ajoaika on noin 1,5 s per siemen.

### id0

| # | pi_tab | Tyyppi | Rivikartat (h=0..3) | 201 / 202 / 203 | Mediaani | Max solu | ≥8 |
|---:|---|---|---|---|---:|---|---|
| 0 | `3,10,4,13,7,14,8,1,11,2,12,5,15,6,0,9` | RRRR | id R+2 R+1 R-1 | 33 / 46 / 36 | 36 | 2 / 3 / 2 | 0 / 0 / 0 |
| 1 | `3,10,4,13,15,6,0,9,11,2,12,5,7,14,8,1` | SSSS | S0 S2 S1 S3 | 8346 / 8475 / 8501 | 8475 | 471 / 478 / 496 | 0 / 0 / 0 |
| 2 | `3,10,12,5,7,14,0,9,11,2,4,13,15,6,8,1` | RRRR | id R+2 R-1 R+1 | 28 / 39 / 34 | 34 | 2 / 3 / 2 | 0 / 0 / 0 |
| 3 | `3,10,12,5,15,6,8,1,11,2,4,13,7,14,0,9` | SSSS | S0 S2 S3 S1 | 8399 / 8395 / 8338 | 8395 | 497 / 500 / 492 | 0 / 0 / 0 |
| 4 | `7,14,0,9,3,10,12,5,15,6,8,1,11,2,4,13` | SSSS | S1 S3 S0 S2 | 8372 / 8372 / 8286 | 8372 | 502 / 492 / 520 | 0 / 0 / 0 |
| 5 | `7,14,0,9,11,2,4,13,15,6,8,1,3,10,12,5` | RRRR | R+1 R-1 id R+2 | 28 / 38 / 33 | 33 | 2 / 3 / 2 | 0 / 0 / 0 |
| 6 | `7,14,8,1,3,10,4,13,15,6,0,9,11,2,12,5` | SSSS | S1 S3 S2 S0 | 8220 / 8108 / 8359 | 8220 | 497 / 500 / 492 | 0 / 0 / 0 |
| 7 | `7,14,8,1,11,2,12,5,15,6,0,9,3,10,4,13` | RRRR | R+1 R-1 R+2 id | 28 / 39 / 36 | 36 | 2 / 3 / 2 | 0 / 0 / 0 |
| 8 | `11,2,4,13,7,14,0,9,3,10,12,5,15,6,8,1` | SSSS | S2 S0 S1 S3 | 8430 / 8537 / 8367 | 8430 | 489 / 488 / 472 | 0 / 0 / 0 |
| 9 | `11,2,4,13,15,6,8,1,3,10,12,5,7,14,0,9` | RRRR | R+2 id R+1 R-1 | 26 / 39 / 31 | 31 | 2 / 3 / 2 | 0 / 0 / 0 |
| 10 | `11,2,12,5,7,14,8,1,3,10,4,13,15,6,0,9` | SSSS | S2 S0 S3 S1 | 8380 / 8397 / 8201 | 8380 | 486 / 479 / 501 | 0 / 0 / 0 |
| 11 | `11,2,12,5,15,6,0,9,3,10,4,13,7,14,8,1` | RRRR | R+2 id R-1 R+1 | 24 / 38 / 40 | 38 | 2 / 3 / 2 | 0 / 0 / 0 |
| 12 | `15,6,0,9,3,10,4,13,7,14,8,1,11,2,12,5` | RRRR | R-1 R+1 id R+2 | 26 / 39 / 34 | 34 | 2 / 3 / 2 | 0 / 0 / 0 |
| 13 | `15,6,0,9,11,2,12,5,7,14,8,1,3,10,4,13` | SSSS | S3 S1 S0 S2 | 8630 / 8278 / 8484 | 8484 | 499 / 496 / 505 | 0 / 0 / 0 |
| 14 | `15,6,8,1,3,10,12,5,7,14,0,9,11,2,4,13` | RRRR | R-1 R+1 R+2 id | 24 / 40 / 30 | 30 | 2 / 3 / 2 | 0 / 0 / 0 |
| 15 | `15,6,8,1,11,2,4,13,7,14,0,9,3,10,12,5` | SSSS | S3 S1 S2 S0 | 8388 / 8455 / 8254 | 8388 | 478 / 512 / 490 | 0 / 0 / 0 |

| Tyyppi | Jäseniä | Mediaanit |
|---|---:|---|
| RRRR | 8 | 30, 31, 33, 34, 34, 36, 36, 38 |
| SSSS | 8 | 8220, 8372, 8380, 8388, 8395, 8430, 8475, 8484 |

max/min mediaani: 282.8

### Ryhmän 2 paras

| # | pi_tab | Tyyppi | Rivikartat (h=0..3) | 201 / 202 / 203 | Mediaani | Max solu | ≥8 |
|---:|---|---|---|---|---:|---|---|
| 0 | `3,6,8,13,15,10,4,1,11,14,0,5,7,2,12,9` | SRSR | S0 R+1 S2 R-1 | 78 / 93 / 75 | 78 | 2 / 3 / 2 | 4 / 3 / 2 |
| 1 | `3,6,12,9,15,10,0,5,11,14,4,1,7,2,8,13` | SRRS | S0 R+1 R-1 S2 | 54 / 49 / 41 | 49 | 4 / 4 / 4 | 0 / 0 / 0 |
| 2 | `3,14,4,9,15,2,8,5,11,6,12,1,7,10,0,13` | SRRS | S0 R-1 R+1 S2 | 50 / 58 / 40 | 50 | 3 / 5 / 3 | 0 / 0 / 0 |
| 3 | `3,14,8,5,15,2,4,9,11,6,0,13,7,10,12,1` | SRSR | S0 R-1 S2 R+1 | 136 / 129 / 84 | 129 | 3 / 3 / 2 | 7 / 6 / 4 |
| 4 | `7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9` | RSSR | R+1 S0 S2 R-1 | 48 / 52 / 39 | 48 | 4 / 3 / 3 | 0 / 0 / 0 |
| 5 | `7,2,12,9,11,14,0,5,15,10,4,1,3,6,8,13` | RSRS | R+1 S0 R-1 S2 | 85 / 103 / 70 | 85 | 2 / 3 / 2 | 4 / 3 / 2 |
| 6 | `7,10,0,13,11,6,12,1,15,2,8,5,3,14,4,9` | RSSR | R+1 S2 S0 R-1 | 60 / 63 / 45 | 60 | 4 / 4 / 3 | 0 / 0 / 0 |
| 7 | `7,10,12,1,11,6,0,13,15,2,4,9,3,14,8,5` | RSRS | R+1 S2 R-1 S0 | 129 / 131 / 115 | 129 | 3 / 3 / 4 | 7 / 6 / 4 |
| 8 | `11,6,0,13,7,10,12,1,3,14,8,5,15,2,4,9` | SRSR | S2 R+1 S0 R-1 | 120 / 116 / 93 | 116 | 3 / 3 / 2 | 7 / 6 / 4 |
| 9 | `11,6,12,1,7,10,0,13,3,14,4,9,15,2,8,5` | SRRS | S2 R+1 R-1 S0 | 65 / 49 / 48 | 49 | 5 / 3 / 4 | 0 / 0 / 0 |
| 10 | `11,14,0,5,7,2,12,9,3,6,8,13,15,10,4,1` | SRSR | S2 R-1 S0 R+1 | 80 / 81 / 64 | 80 | 2 / 3 / 2 | 4 / 3 / 2 |
| 11 | `11,14,4,1,7,2,8,13,3,6,12,9,15,10,0,5` | SRRS | S2 R-1 R+1 S0 | 51 / 45 / 39 | 45 | 5 / 3 / 3 | 0 / 0 / 0 |
| 12 | `15,2,4,9,3,14,8,5,7,10,12,1,11,6,0,13` | RSRS | R-1 S0 R+1 S2 | 124 / 124 / 93 | 124 | 3 / 3 / 2 | 7 / 6 / 4 |
| 13 | `15,2,8,5,3,14,4,9,7,10,0,13,11,6,12,1` | RSSR | R-1 S0 S2 R+1 | 65 / 52 / 46 | 52 | 4 / 3 / 4 | 0 / 0 / 0 |
| 14 | `15,10,0,5,3,6,12,9,7,2,8,13,11,14,4,1` | RSSR | R-1 S2 S0 R+1 | 48 / 41 / 43 | 43 | 3 / 3 / 6 | 0 / 0 / 0 |
| 15 | `15,10,4,1,3,6,8,13,7,2,12,9,11,14,0,5` | RSRS | R-1 S2 R+1 S0 | 78 / 81 / 70 | 78 | 2 / 3 / 2 | 4 / 3 / 2 |

| Tyyppi | Jäseniä | Mediaanit |
|---|---:|---|
| RSRS | 4 | 78, 85, 124, 129 |
| RSSR | 4 | 43, 48, 52, 60 |
| SRRS | 4 | 45, 49, 49, 50 |
| SRSR | 4 | 78, 80, 116, 129 |

max/min mediaani: 3.0

Havaintoja (ei hypoteesitestejä):
- **id0:** tyyppi erottaa jäsenet 16/16. Kahdeksan RRRR-jäsenen mediaanit ovat 30–38, ja kahdeksan SSSS-jäsenen 8 220–8 484. Tämä toistaa aiemman raportin kierrot/peilaukset-jaon. Tasot ovat 201–203-siemenillä hieman korkeampia kuin seulontasiemenillä (aiemmin 15–23). Jäsenmäärät ovat 8 + 8.
- **Ryhmä 2:** symmetriset tyypit RSSR ja SRRS (4 + 4 jäsentä) saavat mediaanit 43–60. Vuorottelevat tyypit RSRS ja SRSR (4 + 4) jakautuvat kahteen alanippuun: 78–85 ja 116–129. Vain vuorottelevilla tyypeillä on ≥ 8 sanan klustereita (2–7 per ajo N = 2e6:lla). Ryhmän 2 paras (jäsen 4, RSSR) ei ole niiden joukossa.

## 6. T2: r5, N = 2e8, MSB, siemenet 201–203

Ideaali on noin 190,7. Ajot pilkottiin 2e7 näytteen paloihin, ja pilkottu ajo on bitintarkasti sama kuin yksi pitkä ajo (vaihe 0).

| Reititys | 201 / 202 / 203 | Max solu (sijainti) | ≥2-multiplisiteetti | Aika / siemen |
|---|---|---|---|---|
| current | 183 / 222 / 187 | 2 (2, 6, 15) / 2 (2, 1, 9) / 2 (8, 14, 0) | 0 | 185 s / 187 s / 186 s |
| id0 | 194 / 189 / 181 | 2 (5, 12, 6) / 2 (1, 3, 1) / 2 (2, 3, 12) | 0 | 186 s / 187 s / 189 s |
| g2_best | 190 / 181 / 197 | 2 (4, 4, 14) / 2 (1, 0, 13) / 2 (2, 10, 13) | 0 | 188 s / 189 s / 191 s |
| g4 | 213 / 206 / 179 | 2 (1, 15, 4) / 2 (8, 4, 7) / 2 (1, 0, 4) | 0 | 189 s / 190 s / 189 s |

**2e9-ehto.** Omistajan sääntö kirjattiin koodiin commitissa 7817b43 ennen kuin 2e8-tuloksia luettiin. 2e9 ajetaan vain, jos jokin aggregaatti on yli 2 × ideaali (noin 381) tai jokin solu saa ≥ 3 osumaa vähintään kahdella siemenellä.
- Ehto ei täyttynyt: suurin aggregaatti on 222, suurin solu on 2, eikä yksikään solu saanut ≥ 3 osumaa millään siemenellä.
- Yhdessäkään kvartetissa ei palannut kahta sanaa yhtä aikaa (multiplisiteetti ≥ 2: 0).
- **Tulos: r5 kohinassa N = 2×10⁸:lla.** 2e9-ajoa ei tehty.

## 7. T3: ryhmän 4 paluusanasolu ja rotaatioindeksit

**Aineisto.** GPU tallensi T5:n r4 MSB -ajoista (N = 2e7, siemenet 201–203) jokaisen kvartetin, jonka m ≥ 8. Tallennettiin näyteindeksi `it`, wd, wn, m ja paluumaski. Tällaisia kvartetteja oli vain ryhmällä 4 ja ehdokas 1:llä, yhteensä 246. id0:lla, ryhmän 2 parhaalla ja nykyisellä reitityksellä niitä oli 0.

**Menetelmä** (`handoff_t3.py`):
- CPU tuottaa kvartetin uudelleen samalla splitmix64-vedolla ja tarkistaa paluumaskin. Maski täsmäsi kaikissa 246 kvartetissa.
- Jokaisesta kvartetista tallennetaan 8 rotaatioindeksiä (4 riviä × (i1, i2)) neljästä kohdasta: x1:n (p1) ensimmäinen kierros eteenpäin (r = 3), x2:n (p2) ensimmäinen kierros eteenpäin sekä y3:n ja y4:n paluupuolen ensimmäinen kierros (r = 0).
- Tausta: samat suureet samasta solusta näytteille it = 0…1999, joista tallennetut kvartetit on jätetty pois.

**Testattu hypoteesi (ehdoton):** osumat liittyvät rotaatioindeksien nolliin. Muistion 30.5 tulkinnan mukaan x1:n ensimmäisen kierroksen kaikki 8 indeksiä ovat 0.

**Siemenen 201 solu (15,11):** 14 kvartettia, kaikilla m = 13, ja palaamatta jäävät sanat [12, 13, 15]. x1:n indeksit ja kvartettien `it`-arvot ovat tiedostossa `t3.json`.

| Reititys | Siemen | (wd,wn) | Kvartetteja | m | Palaamattomat sanat | i2(delta-rivi)=0 | x1 nollat/8 (ka) | tausta (ka, B=2000) |
|---|---:|---|---:|---|---|---|---:|---:|
| g4 | 201 | (3,15) | 9 | 13,14 | [0, 1, 3] tai [1, 3] | 9/9 | 1.33 | 0.244 |
| g4 | 201 | (7,3) | 8 | 13 | [4, 5, 7] | 8/8 | 1.50 | 0.288 |
| g4 | 201 | (11,7) | 9 | 13,14 | [8, 9, 11] tai [9, 11] | 9/9 | 1.33 | 0.264 |
| g4 | 201 | (15,11) | 14 | 13 | [12, 13, 15] | 14/14 | 1.14 | 0.253 |
| g4 | 202 | (3,15) | 10 | 13,14 | [0, 1, 3] tai [1, 3] | 10/10 | 1.10 | 0.238 |
| g4 | 202 | (7,3) | 14 | 13 | [4, 5, 7] | 14/14 | 1.29 | 0.233 |
| g4 | 202 | (11,7) | 9 | 13 | [8, 9, 11] | 9/9 | 1.00 | 0.249 |
| g4 | 202 | (15,11) | 8 | 13 | [12, 13, 15] | 8/8 | 1.50 | 0.239 |
| g4 | 203 | (3,15) | 11 | 13 | [0, 1, 3] | 11/11 | 1.18 | 0.251 |
| g4 | 203 | (7,3) | 17 | 13 | [4, 5, 7] | 17/17 | 1.29 | 0.252 |
| g4 | 203 | (11,7) | 8 | 13 | [8, 9, 11] | 8/8 | 1.12 | 0.265 |
| g4 | 203 | (15,11) | 8 | 13 | [12, 13, 15] | 8/8 | 1.38 | 0.246 |
| cand1 | 201 | (3,4) | 10 | 13 | [0, 1, 3] | 10/10 | 1.20 | 0.250 |
| cand1 | 201 | (7,12) | 6 | 13,14 | [4, 5, 7] tai [5, 7] | 6/6 | 1.33 | 0.247 |
| cand1 | 201 | (11,12) | 6 | 13 | [8, 9, 11] | 6/6 | 1.33 | 0.264 |
| cand1 | 201 | (15,4) | 10 | 13,14 | [12, 13, 15] tai [13, 15] | 10/10 | 1.30 | 0.263 |
| cand1 | 202 | (3,4) | 9 | 13 | [0, 1, 3] | 9/9 | 1.22 | 0.242 |
| cand1 | 202 | (7,12) | 8 | 13 | [4, 5, 7] | 8/8 | 1.00 | 0.241 |
| cand1 | 202 | (11,12) | 8 | 13,14 | [8, 9, 11] tai [9, 11] | 8/8 | 1.12 | 0.247 |
| cand1 | 202 | (15,4) | 13 | 13 | [12, 13, 15] | 13/13 | 1.62 | 0.255 |
| cand1 | 203 | (3,4) | 14 | 13 | [0, 1, 3] | 14/14 | 1.07 | 0.257 |
| cand1 | 203 | (7,12) | 12 | 13 | [4, 5, 7] | 12/12 | 1.25 | 0.262 |
| cand1 | 203 | (11,12) | 13 | 13 | [8, 9, 11] | 13/13 | 1.23 | 0.259 |
| cand1 | 203 | (15,4) | 12 | 13 | [12, 13, 15] | 12/12 | 1.00 | 0.248 |

Sarake "x1 nollat/8" sisältää myös delta-rivin i2-indeksin. Tausta-arvo on noin 0,25 = 8/32.

**Kumoavat tulokset:**
- **Kaikki kahdeksan indeksiä nollia:** 0 kvartettia 246:sta. Muistion all8-ehto ei selitä yhtäkään ilman ehtoa löydettyä klusteria.
- **Muut seitsemän x1-indeksiä:** nollia on keskimäärin 0,240 per kvartetti. Satunnaisodotus on 7/32 ≈ 0,219.
- **Paluupuolen ensimmäinen kierros:** y3:n ja y4:n 16 indeksistä nollia on keskimäärin 0,545, kun odotus on 0,5. Ei yliedustusta.

**Tukeva tulos (havainto jälkikäteen, ei ennalta kirjattu hypoteesi):**
- **Delta-rivin i2 = 0 kaikissa kvartetissa (246/246).** i2 = ((p2' ^ rc)·phi) >> 27 lasketaan x1:n ensimmäisellä kierroksella sillä rivillä, jolla delta-sana on. Taustanäytteissä sama indeksi on 0 osuudella 0,0327 (48 000 näytettä), kun odotus on 1/32.
- **Delta-rivin i1 eroaa x1:n ja x2:n välillä tasan 16:lla kaikissa 246 kvartetissa.** Tämä on odotettu deterministinen MSB-siirtymä (muistio 27.1).
- **Palaamattomat sanat** ovat aina delta-rivin sanat paitsi sana p2 (esim. wd = 15 → [12, 13, 15]). Muutamassa kvartetissa (m = 14) palaa myös rivin ensimmäinen sana.

Näistä ei voi päätellä mekanismia, eikä niistä tehdä hyökkäys- eikä turvallisuusväitteitä.

Tätä havaintoa on testattu myöhemmin ennalta kirjatulla testillä uusilla siemenillä; tulokset ovat kohdassa 14.

## 8. T4: bittimarginaalit ja nabla-bitti 4, N = 2e6, r4, siemenet 301–303

**Määritelmät** (`bit_margins.py`:n mukaisesti, ydin `boom_ext` mode 2):
- delta-marginaali[b]: delta käyttää bittiä b ja nabla bittiä 31
- nabla-marginaali[b]: delta käyttää bittiä 31 ja nabla bittiä b.

Bittejä 0–31 on molemmilla puolilla. MSB × MSB -ajo tallennetaan kerran, delta-puolelle. Ajoaika on 1,4–5,7 s per ajo, ja kaikki 1 512 ajoa ovat tiedostossa `t4.jsonl`.

| Reititys | pi_tab | nabla-bitti 4 (301/302/303) | muiden nabla-bittien (0–30, ei 4) mediaanien mediaani | MSB×MSB | delta-bittien 0–30 mediaanien mediaani / max |
|---|---|---|---:|---|---|
| current | `1,6,11,12,5,10,15,0,9,14,3,4,13,2,7,8` | 4 320 / 4 431 / 4 281 | 24 | 250 566 / 249 902 / 251 003 | 68 / 623 (bitti 22) |
| id0 | `11,2,12,5,15,6,0,9,3,10,4,13,7,14,8,1` | 403 / 395 / 391 | 4 | 43 / 33 / 20 | 6 / 12 (bitti 12) |
| g2_best | `7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9` | 114 / 81 / 88 | 16 | 45 / 64 / 51 | 4 / 10 (bitti 16) |
| g4 | `7,10,12,1,11,14,0,5,15,2,4,9,3,6,8,13` | 70 / 72 / 94 | 40 | 75 / 92 / 101 | 3 / 14 (bitti 16) |
| cand1 | `3,10,5,15,1,4,8,14,11,2,13,7,9,12,0,6` | 6 559 / 6 455 / 6 353 | 4 | 88 / 72 / 104 | 45 / 64 (bitti 22) |
| rand0 | `14,7,11,0,5,1,10,12,6,15,3,8,13,9,2,4` | 359 003 799 / 358 999 989 / 359 004 749 | 359 012 196 | 428 484 157 / 428 489 549 / 428 486 759 | 383 627 753 / 383 999 998 (bitti 22) |
| rand1 | `13,11,15,6,9,10,12,0,5,3,7,14,1,2,4,8` | 37 419 795 / 37 410 686 / 37 423 422 | 37 409 254 | 127 390 923 / 127 384 152 / 127 386 227 | 119 186 546 / 119 387 344 (bitti 22) |
| rand2 | `2,6,11,5,7,0,12,1,10,14,3,13,15,8,4,9` | 153 922 385 / 153 928 873 / 153 940 630 | 153 887 012 | 179 455 312 / 179 464 348 / 179 448 674 | 179 461 971 / 179 788 424 (bitti 22) |

**Vertailu aiempaan** (N = 2e5, siemen 101; ×10 skaalattuna): nykyinen 398 → 3 980, ehdokas 1 611 → 6 110 ja id0 38 → 380. Nyt mediaanit ovat 4 320, 6 455 ja 395, eli 4–9 % suuremmat.

**Kysymys: onko signaali reitityksestä riippumaton?**
- Nabla-bitti 4 on koholla kaikilla viidellä testatulla reitityksellä verrattuna saman reitityksen muihin nabla-bitteihin:

  | Reititys | nabla-bitti 4 / muiden bittien mediaani |
  |---|---|
  | ehdokas 1 | 6 455 / 4 |
  | nykyinen | 4 320 / 24 |
  | id0 | 395 / 4 |
  | ryhmä 2 paras | 88 / 16 |
  | ryhmä 4 | 72 / 40 (1,8×, heikoin) |

- Signaali on siis olemassa jokaisella reitityksellä, mutta sen voimakkuus riippuu reitityksestä: noin 90-kertainen ero ryhmän 4 ja ehdokas 1:n välillä.
- Satunnaiskontrolleista kysymykseen ei saa vastausta, koska niiden kaikkien bittien tausta on 3,7e7–3,6e8.
  - rand0:lla nabla-bitti 4 ei ole koholla.
  - rand1:llä ja rand2:lla bitti 4 on 12 000–40 000 suurempi kuin muiden bittien mediaani. Varianssiarviota tällä taustalla ei ole.
  - Kontrollien nabla-biteissä 26–30 on nouseva trendi.
- Delta-puolella nykyisellä reitityksellä on huippuja biteissä 10–12, 19, 22, 25 ja 26 (max 623, bitti 22). Muilla reitityksillä delta-puoli on tasainen (mediaanit 3–45).

## 9. P3: MSB-painotesti, N = 2e6, siemen 201, r4 ja r5 (commit f30671b)

**Määritelmä** (`handoff_msbweight.py`):
- Jokaiselle delta-sanalle wd: x satunnainen (`numpy.default_rng(201)`) ja x' = x ^ MSB(wd). Lasketaan D = F(x) ^ F(x'), missä F = `ref.map119_forward`.
- Keskipaino = 512-bittisen D:n Hamming-paino keskiarvona yli näytteiden, ja sen jälkeen keskiarvona yli 16 wd:n.
- MSB-sanat = niiden sanojen määrä, joissa D[w] == 0x80000000 täsmälleen.
- Satunnaisodotus on noin 2,4e-7 per (näyte, wd) eli 16 × 2⁻³², yhteensä noin 0,12 osumaa 2e6 × 16 kokeesta.

**Kalibrointi:** nykyinen r4 antaa keskipainon 244,503 ja 0,500004 MSB-sanaa näytettä kohden. Aiemmin mitattiin 244,5 ja noin 0,5, joten tulos täsmää. MSB kantautuu sanoissa 2, 6, 10 ja 14 (2,0 per näyte), ja sanat 1, 5, 9 ja 13 antavat nollasanan. Tämäkin vastaa muistion osiota 32.

| Reititys | r | Keskipaino (ka) | Min (wd) | MSB-sanoja/näyte (ka) | MSB-sanoja yht. | Nollasanoja yht. | Aika |
|---|---:|---:|---:|---:|---:|---:|---|
| current | 4 | 244.5028 | 226.001 | 0.5 | 16 000 120 | 8 000 000 | 29 s |
| current | 5 | 256.0020 | 255.989 | 0 | 0 | 0 | 29 s |
| id0 | 4 | 256.0003 | 255.988 | 1.87e-07 | 6 | 0 | 27 s |
| id0 | 5 | 256.0030 | 255.987 | 0 | 0 | 0 | 29 s |
| g2_best | 4 | 256.0009 | 255.986 | 1.87e-07 | 6 | 0 | 27 s |
| g2_best | 5 | 256.0014 | 255.991 | 0 | 0 | 1 | 30 s |
| g4 | 4 | 256.0022 | 255.992 | 1.87e-07 | 6 | 6 | 28 s |
| g4 | 5 | 256.0019 | 255.986 | 0 | 0 | 0 | 32 s |
| cand1 | 4 | 255.9973 | 255.984 | 0 | 0 | 0 | 31 s |
| cand1 | 5 | 256.0029 | 255.987 | 0 | 0 | 0 | 34 s |
| rand0 | 4 | 246.3766 | 208.987 | 0.375 | 12 000 021 | 8 000 088 | 33 s |
| rand0 | 5 | 256.0004 | 255.987 | 1.25e-07 | 4 | 0 | 39 s |
| rand1 | 4 | 255.9908 | 255.970 | 2.34e-06 | 75 | 36 | 34 s |
| rand1 | 5 | 255.9979 | 255.975 | 0 | 0 | 0 | 32 s |
| rand2 | 4 | 255.9989 | 255.981 | 1.56e-07 | 5 | 24 | 30 s |
| rand2 | 5 | 255.9998 | 255.989 | 0 | 0 | 1 | 32 s |

**Huomio porttiin P3** ("keskipaino ≥ 255,9 ja MSB-sanoja 0,0"):
- id0:lla, ryhmän 2 parhaalla ja ryhmällä 4 on r4:llä kullakin 6 täsmällistä MSB-sanaa, kun satunnaisodotus on noin 0,12.
- Keskiarvona tämä on 1,9e-7, joka kahden desimaalin tarkkuudella pyöristyy arvoon 0,0. Tiukka tulkinta "0" ei täyty.
- Tulkinta jätetään omistajalle; tämä raportti ei päätä porttia.

## 10. Kriteerien syötteet (kohta 6; vain raakaluvut, ei päätöstä)

| Syöte | id0 | ryhmä 2 paras | ryhmä 4 | Lähde |
|---|---|---|---|---|
| P1: r5, N = 2e7, MSB-aggregaatti per siemen | 15 / 18 / 14 | 13 / 18 / 22 | 26 / 14 / 17 | T5 |
| P1: r5, N = 2e7, satunnaisbittiaggregaatti per siemen | 26 / 14 / 21 | 21 / 19 / 19 | 25 / 20 / 12 | T5 |
| P2: PractRand r4, 4 GiB (uusi koe164 perm -määritelmä, kohta 13) | ei poikkeamia missään tarkistuspisteessä | 2 × unusual (256 ja 512 MiB), 1–4 GiB:ssä ei poikkeamia | EI AJETTU | kohta 13 |
| P3: r4 / r5 keskipaino | 256,0003 / 256,0030 | 256,0009 / 256,0014 | 256,0022 / 256,0019 | P3 |
| P3: r4 / r5 MSB-sanoja yhteensä | 6 / 0 | 6 / 0 | 6 / 0 | P3 |
| P4: ≥ 8 sanan klusterit, r5, N = 2e7, per siemen | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | T5 |
| P5: ankkurit | läpi (uusi ankkuri, kohta 1.1.3) | | | vaihe 0 |
| J1: r4 MSB-mediaani / satunnaisbittimediaani | 268 / 160 | 474 / 65 | 608 / 28 | T5 |
| J2: ≥ 8 sanan klusterit, r4, N = 2e7, MSB, per siemen | 0 / 0 / 0 | 0 / 0 / 0 | 40 / 41 / 44 | T5 |
| J2: samat, satunnaisbitti | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 2 | T5 |
| J3: orbitin max/min mediaani (N = 2e6, alkuperäiset vakiot, siemenet 201–203) | 282,8 | 3,0 | EI AJETTU (ryhmän 4 orbit ei kuulunut T1:een) | T1 |

| J3 (rajattu): yksittäisen jäsenen max/min mediaani yli 8 vakiotapauksen (N = 2e6, siemenet 201–203) | 2,11 | 1,47 | EI AJETTU | kohta 12 |
| J3 (rajattu): ≥ 8 sanan klusterit 8 vakiotapauksessa, yhteensä | 0 | 0 | EI AJETTU | kohta 12 |

Muistion J3 (16 orbitin jäsentä × 8 vakiotapausta) on ajettu vain osittain: alkuperäisillä vakioilla koko orbitille (T1) ja kaikilla 8 vakiotapauksella vain yksittäiselle jäsenelle (kohta 12).

## 11. Muutosehdotukset (kirjattu 2026-12-23; ei toteutettu)

1. **T4:n satunnaiskontrollit, syy: kohta 1.2.2.** Ehdotus: valitse kontrollit seulonnan läpäisseistä luokista (`screen_r4_zero.jsonl`, status "screened"), jotta tausta olisi samaa kokoluokkaa kuin finalisteilla. Valinta pitää kiinnittää etukäteen.
2. **P3-portin muotoilu, syy: kohta 9.** Ehdotus: muuta muotoilu "MSB-sanoja 0,0" muotoon, jossa kynnys on osumamäärä suhteessa satunnaisodotukseen. Toinen vaihtoehto on kiinnittää pyöristystarkkuus.
3. **Solu w = wd, syy: kohta 1.1.2.** Ehdotus: harkitse, raportoidaanko delta-sanan solu erikseen määritelmällä q1[wd]^q2[wd] == δ. Tämä vaikuttaisi kaikkiin aggregaatteihin, joten päätös kuuluu omistajalle ennen uusia ajoja.

## 12. J3: vakioiden robustisuus, yksittäinen jäsen × 8 vakiotapausta (lisäpyyntö 2026-12-23)

**Rajaus.** Testi ajettiin vain kahdelle reititykselle, g2_best ja id0, ei kummankaan orbitin kaikille 16 jäsenelle. Tässä raportoitu max/min-suhde lasketaan yhden reitityksen vakiotapausten mediaaneista. Se ei ole sama luku kuin muistion J3:n orbitin suhde (16 jäsentä × 8 tapausta): esimerkiksi id0:n orbitin suhde alkuperäisillä vakioilla oli 282,8 (kohta 5).

**Vakiotapaukset.** Tapaukset luettiin lokista `logs/protocol_robust_g2.jsonl` (kentät case, rc_base ja T): {T_orig, T0, T1, T2} × {rc-pohja 65, 1}. Taulukot T0–T2 ovat tiedostossa `logs/robust_constants_meta.json`. Kierrosvakiot lasketaan muodossa rc = rc_base + 4r + j ja k = T[r&7] + phi·rc.

**Ydin.** `gpu/handoff_const_kernels.cu` (funktio `boom_ext_const`) on kopio tiedostosta `handoff_kernels.cu`, ja siihen on tehty vain kaksi muutosta: rc-pohja ja T-taulu annetaan parametreina. Commitoitu `handoff_kernels.cu` pysyi ennallaan.

**Tarkistus ennen ajoja** (`logs/handoff/j3_verify.json`, commit 57c2c09, puhdas työpuu):
1. Alkuperäisillä vakioilla tulos on solu solulta sama kuin `boom_ext`:llä (g2_best ja id0, r4 ja r5, N = 2e5, siemen 7): 4/4.
2. Uusi ydin toistaa kaikki 48 vanhaa arvoa täsmälleen (aggregaatti ja suurin solu): `protocol_robust_g2.jsonl` (g2_best) ja `protocol_robust_g1.jsonl` (id0), 8 tapausta × 3 siementä 104372000265315–17, N = 2e6. Tämä vahvistaa myös vanhan, repossa puuttuvan skriptin rc-määritelmän.

Ajuri ajaa varsinaisen testin vain, jos tarkistus on mennyt läpi samalla ytimellä ja ajurilla (sha256-vertailu).

**Ajo.** Komento oli `$PY cryptanalysis/v03_routing/src/handoff_j3.py run` ja sen jälkeen `... summary`, commitista 57c2c09 puhtaalla työpuulla. Ytimen sha256 on df5bc3ce… ja ajurin 1fd21e00…. Asetukset: r4, MSB, N = 2e6, siemenet 201–203. Ajoja oli 48, ja kukin kesti noin 1,6 s. Raakaluvut ovat tiedostossa `logs/handoff/j3_constants.jsonl` ja yhteenveto tiedostossa `logs/handoff/j3_summary.json`.

| Vakiotapaus | g2_best 201 / 202 / 203 | Mediaani | Max solu | ≥8 | id0 201 / 202 / 203 | Mediaani | Max solu | ≥8 |
|---|---|---:|---|---|---|---:|---|---|
| T_orig_rc65 | 48 / 52 / 39 | 48 | 4 / 3 / 3 | 0 / 0 / 0 | 24 / 38 / 40 | 38 | 2 / 3 / 2 | 0 / 0 / 0 |
| T0_rc65 | 40 / 52 / 49 | 49 | 3 / 4 / 5 | 0 / 0 / 0 | 24 / 27 / 42 | 27 | 1 / 3 / 5 | 0 / 0 / 0 |
| T0_rc1 | 40 / 46 / 32 | 40 | 4 / 6 / 4 | 0 / 0 / 0 | 29 / 29 / 25 | 29 | 3 / 2 / 2 | 0 / 0 / 0 |
| T1_rc65 | 44 / 36 / 32 | 36 | 3 / 4 / 3 | 0 / 0 / 0 | 28 / 24 / 22 | 24 | 3 / 2 / 2 | 0 / 0 / 0 |
| T1_rc1 | 49 / 71 / 53 | 53 | 3 / 5 / 3 | 0 / 0 / 0 | 17 / 27 / 27 | 27 | 2 / 2 / 2 | 0 / 0 / 0 |
| T2_rc65 | 47 / 60 / 37 | 47 | 5 / 4 / 3 | 0 / 0 / 0 | 36 / 34 / 14 | 34 | 3 / 2 / 1 | 0 / 0 / 0 |
| T2_rc1 | 46 / 59 / 46 | 46 | 5 / 4 / 3 | 0 / 0 / 0 | 23 / 31 / 28 | 28 | 4 / 2 / 2 | 0 / 0 / 0 |
| T_orig_rc1 | 39 / 50 / 61 | 50 | 2 / 4 / 3 | 0 / 0 / 0 | 13 / 18 / 24 | 18 | 1 / 2 / 2 | 0 / 0 / 0 |

| Reititys | Suurin / pienin vakiotapauksen mediaani | max/min | ≥ 8 sanan klusterit yhteensä (24 ajoa) |
|---|---|---:|---:|
| g2_best | 53 (T1_rc1) / 36 (T1_rc65) | 1,47 | 0 |
| id0 | 38 (T_orig_rc65) / 18 (T_orig_rc1) | 2,11 | 0 |

Ristiintarkistus: alkuperäisten vakioiden tapaus (T_orig_rc65) antaa samat luvut kuin T1:n vastaavat orbitin jäsenet (g2_best = jäsen 4: 48 / 52 / 39; id0 = jäsen 11: 24 / 38 / 40).

Raportti ei arvioi tämän perusteella J3-kriteeriä eikä valitse finalistia.

## 13. P2: PractRand r4, 4 GiB (lisäpyyntö 2026-12-23)

**Tämä on uusi, repoon sidottu määritelmä, eikä sitä voi verrata suoraan aiempiin `logs/practrand_r4/`-lokeihin.** Aiempien lokien generaattoria ei ole repossa. Kokeilin nykyisellä reitityksellä 256 MiB:iin asti 37 ehdokasmääritelmää: koe164:n viisi perm-tilaa sekä 64-bittisen laskurin sanoissa (w, w+1), w = 0…15, nolla- ja vakiotilassa. Yksikään ei toistanut lokin `current.txt` arvoja (Gap-16:A R = +23 496). Omistaja päätti 2026-12-23 käyttää uutena P2-määritelmänä koe164:n perm-tilaa niin, että pi_tab ja kierrosluku annetaan parametreina.

**Virran määritelmä** (`src/practrand_stream.c`, tila `perm`):
- Laskuri c = 0, 1, 2, …
- Tila alustetaan arvoilla st[i] = 0x9e3779b9·(i+1) + 0x1234567 (mod 2³², i = 0…15), ja laskuri kirjoitetaan sanoihin st[0] = (u32)c ja st[1] = (u32)(c ≫ 32).
- Tila ajetaan map119_R:n läpi annetulla pi_tab-taulukolla: kierrokset r = R−1…0, rc = 65 + 4r + j.
- Kustakin laskurin arvosta tulostetaan 16 sanaa little-endian-järjestyksessä, eli 64 tavua.
- Sama asettelu on `cryptanalysis/koe164_keystream.c`:n perm-tilassa (v0.2-audit).

**Tarkistus ennen ajoja** (`logs/handoff/practrand_check.json`, commit bb5601c, puhdas työpuu): nykyisellä reitityksellä virta on tavu tavulta sama kuin `src/plaque256_perm.c`:n `map119`:llä tuotettu virta. Tämä tarkistettiin kierroksilla R = 4 ja R = 8, kun laskurin arvoja oli 1, 1 000 ja 2²⁰; sha256 täsmäsi kaikissa kuudessa tapauksessa. Ajuri ajaa PractRandin vain, jos tarkistus on mennyt läpi samalla generaattorilähteellä puhtaalla työpuulla.

**Ajot:**
- **PractRand:** versio 0.96, lähdekoodi `PractRand_0.96.zip` (sha256 e4caf7fd…), käännetty paikallisesti hakemistoon `~/tools/PractRand-0.96/PractRand/RNG_test`. Asetukset: core-testijoukko, standard folding (64 bit).
- **Komento:** `practrand_stream perm <pi_tab> 4 5368709120 | RNG_test stdin64 -tlmin 256MB -tlmax 4GB`. Ajot käynnistettiin komennolla `python3 -P cryptanalysis/v03_routing/src/practrand_run.py run g2_best id0 current`. Valitsin `-P` tarvitaan, koska `src/select.py` peittää standardikirjaston `select`-moduulin.
- **Provenienssi:** commit bb5601c, puhdas työpuu. Generaattorilähteen sha256 on bbe5fe6e…, ja metatiedot (myös generaattoribinäärin ja RNG_test-binäärin sha256) ovat tiedostoissa `practrand_<nimi>_r4.meta.json`.
- **Reititykset** ovat samat pi_tab-taulukot kuin kohdassa 3.3: g2_best `7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9`, id0 `11,2,12,5,15,6,0,9,3,10,4,13,7,14,8,1` ja kontrolli current `1,6,11,12,5,10,15,0,9,14,3,4,13,2,7,8`.
- **Ajoajat:** g2_best 42,6 s, id0 42,6 s ja current 1,1 s.
- **Paluukoodit:** RNG_test palautti 0. Generaattori palautti −13 (SIGPIPE), mikä on odotettua, koska RNG_test sulkee putken kohdassa `-tlmax`.

| Tarkistuspiste | g2_best | id0 | current (kontrolli) |
|---|---|---|---|
| 256 MiB | 1 × unusual: `[Low1/64]mod3n(5):(2,9-5)`, R = +10,0, p = 1,0e-4 (198 muuta testiä ilman poikkeamia) | ei poikkeamia (199 testiä) | **FAIL:** Gap-16:A (R = +39,1, p = 6,7e-31), Gap-16:B (R = +72,4, p = 8,1e-59) ja FPF/16:all (R = +13,8, p = 2,0e-12). VERY SUSPICIOUS: FPF/16:(0,14-0) (p = 1,7e-11). unusual: BCFN(2+0,13-2U), FPF/16:(1,14-0) ja FPF/16:cross. |
| 512 MiB | 1 × unusual: `[Low1/64]mod3n(5):(2,9-4)`, R = +8,9, p = 1,7e-4 (212 muuta testiä ilman poikkeamia) | ei poikkeamia (213) | ei ajettu: RNG_test lopetti ensimmäiseen FAIL:iin (oletuskäyttäytyminen) |
| 1 GiB | ei poikkeamia (227) | ei poikkeamia (227) | – |
| 2 GiB | ei poikkeamia (242) | ei poikkeamia (242) | – |
| 4 GiB | ei poikkeamia (256) | ei poikkeamia (256) | – |

g2_best:llä ja id0:lla ei ollut yhtään mildly suspicious-, suspicious-, very suspicious- tai FAIL-tason tulosta.

Aiempi loki `logs/practrand_r4/current_4gib.txt` jatkui FAIL:n ohi, joten sen ajossa on ilmeisesti käytetty jotain muuta valitsinta. En pysty vahvistamaan sitä.

**Lokit** (`logs/handoff/`):
- `practrand_g2_best_r4.txt`, `practrand_id0_r4.txt` ja `practrand_current_r4.txt`: raakalokit
- vastaavat `.meta.json`-tiedostot: metatiedot
- `practrand_check.json`: bittitarkkuuden tarkistus
- `practrand_runs.stdout`: ajojen konsolituloste.

Raportti ei tee porttipäätöstä P2:sta.

## 14. T3: ennalta kirjattu i2 = 0 -testi (H1–H3, lisäpyyntö 2026-12-23)

**Lähtökohta.** Kohdan 7 havainto tehtiin jälkikäteen: kaikissa 246 m ≥ 8 -kvartetissa delta-rivin i2 oli 0. Tässä kohdassa sama asia testataan uusilla siemenillä (401–403), ja ennusteet ja päätössäännöt kirjattiin etukäteen.

**Ennakkokirjaus.** Ennusteet H1–H3 ja niiden päätössäännöt ovat ajurin `src/t3_i2_prereg.py` sanakirjassa `PREREG`. Ne commitoitiin ennen yhtään ajoa (commit 61d0363):
- **H1:** vähintään 95 %:lla uusista klustereista i2 = 0.
- **H2:** suhde f_ehd / f_kaikki on välillä 16–64, ja luokassa i2 ≠ 0 on 0 klusteria.
- **H3:** g2_best:llä on 0 klusteria jokaisella siemenellä.

**Luokka.** Näyte kuuluu luokkaan i2 = 0, jos x1:n (p1) ensimmäisellä kierroksella eteenpäin (r = 3) delta-rivin j = wd ≫ 2 rotaatioindeksi i2 on 0.

**Ydin.** `gpu/t3_i2_kernels.cu` (`boom_i2`) on kopio `boom_ext`:in MSB-polusta. Commitoitu `handoff_kernels.cu` ei muuttunut.
- **cond = 0:** ehdollistamaton polku, jossa veto on sama kuin `boom_ext`:ssä. Jokainen näyte luokitellaan.
- **cond = 1:** ehdollistettu polku, joka käyttää hylkäysotantaa ehdolla i2 = 0. Yritys a näytteelle `it` käyttää samaa splitmix-täyttöä, mutta base' = base ^ 0xC3A5C85C97CB3127 ja indeksi it·4096 + a.

Klusterilla tarkoitetaan kvartettia, jossa m ≥ 8. Ajot tehtiin r4:llä MSB-erolla.

**Tarkistus ennen ajoja** (`logs/handoff/t3_i2_prereg_verify.json`, commit 788e160, puhdas työpuu): kaikki 27 tarkistusta menivät läpi.
- **Ehdollistamaton polku:** vastaa `boom_ext`:iä solu solulta, multiplisiteettihistogrammin ja tallennejoukon osalta reitityksillä g4, cand1 ja g2_best (N = 2e5, siemen 201). Lisäksi g4 N = 2e7, siemen 201 antaa aggregaatin 608 ja 40 klusteria, kuten T5:ssä.
- **Luokkabitti:** vastaa CPU:n uudelleenlaskentaa kahdeksalla (wd, wn)-parilla ja jokaisella tallennetulla klusterilla.
- **Ehdollistettu polku:** kaikki näytteet kuuluvat luokkaan i2 = 0, yrityksiä on keskimäärin 32,0, ja CPU tuottaa tallennetut kvartetit uudelleen.

**Protokollapoikkeamat:**
1. **Ehdollistetun polun tarkistus näki osan tuloksista.** Tarkistuksessa käytettiin siementä 401 ja N = 2e5. Nämä näytteet (it = 0…199 999) ovat varsinaisen ehdollistetun 2e6-ajon alkuosa, joten g4:n 13 klusteria näkyi tarkistuksessa ennen varsinaista ajoa. Päätössäännöt oli commitoitu tätä ennen (61d0363), eikä niitä muutettu.
2. **Ensimmäinen tarkistusajo kaatui** argumentin nimitörmäykseen ennen yhtään tulosta tai lokia. Korjaus on commitissa 788e160, ja tarkistus ajettiin sen jälkeen kokonaan.

**Ajot.** Ajot tehtiin komennolla `$PY cryptanalysis/v03_routing/src/t3_i2_prereg.py run` ja sen jälkeen `... summary`, commitista 788e160 puhtaalla työpuulla. Ytimen sha256 on 056e8090… ja ajurin 9200a74a…. Ajoaika oli 5.8–15.3 s per ajo. Raakaluvut ovat tiedostossa `logs/handoff/t3_i2_prereg_runs.jsonl` ja yhteenveto tiedostossa `logs/handoff/t3_i2_prereg_summary.json`. Konsolituloste on tiedostossa `t3_i2_prereg_runs.stdout`.

### H1: toistuvuus uusilla siemenillä (cond = 0, N = 2e7 per (wd, wn), siemenet 401–403)

| Reititys | Klusterit (401 / 402 / 403) | Yhteensä | i2 = 0 (GPU-luokka) | i2 = 0 (CPU-uudelleenlaskenta) | Osuus | Päätös |
|---|---|---:|---:|---:|---:|---|
| g4 | 37 / 41 / 36 | 114 | 114 | 114 | 100 % | SUPPORTED |
| cand1 | 41 / 31 / 46 | 118 | 118 | 118 | 100 % | SUPPORTED |

### H2: ehdollistaminen (cond = 1, N = 2e6 ehdollistettua näytettä per (wd, wn) ja siemen; vertailuna H1:n cond = 0 -ajot)

f on klusterien määrä jaettuna näytteiden määrällä, kun näytteitä on 256 · N per siemen.

| Reititys | Klusterit ehdolla i2 = 0 (401 / 402 / 403) | f_ehd | f_kaikki | Suhde | Luokka i2 ≠ 0: näytteet / klusterit | Luokka i2 = 0 ehdollistamattomissa: näytteet / klusterit / f | Yrityksiä ka | Päätös |
|---|---|---:|---:|---:|---|---|---:|---|
| g4 | 129 / 118 / 111 | 2,33e-07 | 7,42e-09 | 31,4 | 14 879 990 065 / 0 | 480 009 935 / 114 / 2,37e-07 | 32,00 | SUPPORTED |
| cand1 | 133 / 113 / 154 | 2,6e-07 | 7,68e-09 | 33,9 | 14 879 990 065 / 0 | 480 009 935 / 118 / 2,46e-07 | 32,00 | SUPPORTED |

Ehdollistettujen ajojen aggregaatit ovat g4: 1710 / 1568 / 1474 ja cand1: 1820 / 1551 / 2095. Ideaali on 4096 · 2e6 / 2³² ≈ 1,9.

### H3: g2_best ehdolla i2 = 0 (cond = 1, N = 2e6, siemenet 401–403): SUPPORTED

| Siemen | Aggregaatti | Suurin solu (wd, wn, w) | m ≥ 8 | Multiplisiteetti ≥ 2 |
|---:|---:|---|---:|---|
| 401 | 827 | 37 (3, 15, 2) | 0 | m = 2: 1, m = 4: 108, m = 5: 3 |
| 402 | 872 | 40 (7, 11, 0) | 0 | m = 2: 1, m = 4: 121, m = 5: 4 |
| 403 | 874 | 41 (15, 3, 2) | 0 | m = 2: 5, m = 4: 123, m = 5: 5 |

**Lisähavainto (ei ennalta kirjattu): g2_best:n m = 4 -kvartetit.** Ennuste koski vain m ≥ 8 -klustereita, ja se toteutui. Ehto i2 = 0 nostaa kuitenkin myös g2_best:n rakennetta:
- Aggregaatti on 827–874, kun ideaali on noin 1,9. Ehdollistamaton g2_best antaa N = 2e6:lla noin 48 (kohta 5, jäsen 4: 48 / 52 / 39).
- Suurin solu on 37–41.
- Neljän sanan kvartetteja (m = 4) on 108–123 per siemen.

Tämä on havainto, ei testattu hypoteesi.

Raportti ei tee näistä tuloksista turvallisuus- eikä hyökkäysväitteitä eikä porttipäätöksiä.

## 15. Omistajan päätös: lukittu v0.3-reititys (2026-12-23)

| Pvm | Päätös | Päättäjä |
|---|---|---|
| 2026-12-23 | v0.3:n kierrosten välinen reititys lukitaan: **g2_best**, `pi_tab = [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9]` (new[i] = old[pi[i]] jokaisen kierroksen lopussa) | omistaja |

- **Taulukon lähde:** taulukko on sama kuin kohdan 3.3 g2_best. Se on sama taulukko, jota tämän raportin ajot ja `src/handoff.py`:n `named()["g2_best"]` käyttävät (kohdat 4–14). Taulukko täyttää kelpoisuussäännön (`regroup_s4.is_valid`).
- **Päätöksen tekijä:** päätöksen teki omistaja. Tämä raportti ei valinnut finalistia (toimeksiannon sääntö).
- **Mitä päätös ei sisällä:** päätös ei tee turvallisuusväitettä eikä muuta aiempien kohtien lukuja tai kriteerejä.
- **Seuraava vaihe:** vaiheen 2 final-kokeet (muistio, osio 28) ajetaan tällä reitityksellä.

## 16. Vaihe 2: final-kokeet F1 ja F2 (raakapermutaatio, tagisanat w8..w15; lisäpyyntö 2026-12-23)

**Lähtökohta.** Määritelmät ovat muistiosta: 5.1, 17.6, 23 ja 28. Omistaja hyväksyi 2026-12-23 seuraavat tulkinnat:
- 16 eroa ovat MSB- ja LSB-ero jokaiselle rate-sanalle w0..w7.
- Nollapalautuksen Bonferroni-kynnys on ≥ 12 osumaa.
- R_noise raportoidaan sekä monotonisena että ei-monotonisena.
- C:n final on yksi 12 kierroksen permutaatio.
- Hamming-paino 2 -erot jätetään pois.
- Tulos tulkitaan muistion 4.2 mukaisesti vain A:n kumoavana.
- Omistaja korjasi lisäksi kierrosjärjestyksen (ks. alla). D:tä (F3) ei ajettu.

**Mitattava.** Tagi on S[32:64] XOR K[0:32] eli sanat w8..w15. K kumoutuu erotuksessa, joten mitataan raakapermutaation eroja dx[w] = y1[8+w] ^ y2[8+w].
- Syöte p1 on satunnainen 512-bittinen tila (splitmix64, base = seed ^ (d ≪ 20)).
- p2 on p1, jonka rate-puolella (w0..w7) on käännetty yksi bitti.

**Kierrosjärjestys ja k:n merkitys (tärkeä rajaus).** Kierrokset ajetaan laskevasti, r = R−1 … 0, joten yhden pitkän ajon välitila ei ole lyhyempi map119.
- **Läpiajo A:** yksi map119_8 (r = 7..0). Tila tarkistetaan jokaisen kierroksen jälkeen, k = 1..8.
  - **k = 1..7 ovat map119_8:n prefiksejä** (kierrokset r = 7..8−k), **eivät map119_k:ita**.
  - Vain k = 8 on eksakti map119_8, eli rakenteen A final.
- **Läpiajo C:** eksakti map119_12 (r = 11..0), vain lopputila k = 12 (rakenteen C final).
- Kierroksia k = 9–11 ei mitattu.
- **Vahvistus (ennalta kirjattu):** jos R_noise on välillä 4–6, kyseinen R ajetaan eksaktina map119_R:nä uusilla siemenillä.

**Kokeet ja kynnykset** (`PREREG` tiedostossa `src/final_prereg.py`, commit 9b62fea ennen yhtään ajoa):
- **F1 (nollapalautus):** 16 eroa × 8 tagisanaa, N = 2³² per ero, siemen 501. Odotus on 1 osuma per solu (dx[w] = 0).
  - Solu on kohinan ulkopuolella, jos osumia on ≥ 12. Perusteena on yksipuolinen 4,5σ, Bonferroni 1 536 solun yli; Poisson(1):llä P(X ≥ 12) = 8,3e-10.
  - Ylittäneet läpiajot uusitaan kokonaan siemenellä 502. Uusinta raportoidaan, mutta se ei muuta kohinastatusta.
- **F2 (bittibias):** 256 yhden bitin eroa × 256 tagibittiä, N = 1e8 per ero, siemen 511. z = (c − N/2) / (√N / 2), ja bitti on kohinan ulkopuolella, jos |z| > 5,5.
- **Kohina kohdassa k:** kaikki F1-solut ja kaikki F2-bitit ovat kohinassa.
- **R_noise:** lasketaan jonosta k = 1..8, 12.
  - Monotoninen: pienin k, josta lähtien kaikki jonon myöhemmät k:t ovat kohinassa.
  - Ei-monotoninen: pienin k, joka on kohinassa.
- **A:n tulkinta (muistio 4.2, vain kumoava):** R_noise > 5 tarkoittaa, että A hylätään. Muuten tulos on "A ei kumottu", mikä ei ole näyttöä A:n puolesta. A/C/D-valintaa ei tehdä näistä testeistä; muistion 4.2 mukaan valinta tehdään MILP:llä.

**Tarkistus ennen ajoja** (`logs/handoff/final_prereg_verify.json`, puhdas työpuu): 28/28 tarkistusta meni läpi.
- GPU:n ero-dumppi vastaa numpy-uudelleentoteutusta (`ref.row_forward`, reititys, splitmix-täyttö) molemmilla reitityksillä. Tarkistetut tavat: R = 8 kaikilla k:n arvoilla sekä R = 12 ja R = 5 lopputilassa.
- currentilla GPU vastaa C:n `map119`:ää (`src/plaque256_perm.c`) kierroksilla R = 5, 8 ja 12. k = 8 vastaa `ref.map119_forward(·, 8)`:aa.
- F1:n ja F2:n laskennat vastaavat CPU:ta N = 2¹⁶:lla, ja pilkottu ajo antaa saman tuloksen kuin pilkkomaton.

**Kalibrointi** (`final_prereg_calib.json`, siemen 9001, pelkkä ajanotto, ei tulos): F1 A: 16,12 s; F1 C: 20,94 s; F2 A: 1,64 s; F2 C: 1,49 s. Kahden reitityksen primääriajojen arvio oli 29,7 min.

**Ajot.** Komento oli `$PY cryptanalysis/v03_routing/src/final_prereg.py run`, joka ajaa myös uusinnat, vahvistukset ja yhteenvedon. Ajot tehtiin commitista 9b62fea puhtaalla työpuulla. Ytimen sha256 on 0e633582… ja ajurin e279e72b…. Yksittäisen ajon kesto oli 55–368 s. GPU oli NVIDIA GeForce RTX 3060 Laptop GPU.

### F1: nollapalautus (N = 2³², siemen 501)

| k | Mitä k on | g2_best: solut ≥ 12 / suurin solu | current: solut ≥ 12 / suurin solu |
|---|---|---|---|
| 1 | map119_8:n prefiksi (r = 7..7) | 105 / 2³² | 103 / 2³² |
| 2 | map119_8:n prefiksi (r = 7..6) | 90 / 2³² | 69 / 2³² |
| 3 | map119_8:n prefiksi (r = 7..5) | 23 / 65 780 | 30 / 2³² |
| 4 | map119_8:n prefiksi (r = 7..4) | 0 / 5 | 8 / 2³² |
| 5 | map119_8:n prefiksi (r = 7..3) | 0 / 4 | 0 / 3 |
| 6 | map119_8:n prefiksi (r = 7..2) | 0 / 5 | 0 / 4 |
| 7 | map119_8:n prefiksi (r = 7..1) | 0 / 5 | 0 / 3 |
| 8 | eksakti map119_8 (A) | 0 / 6 | 0 / 5 |
| 12 | eksakti map119_12 (C) | 0 / 4 | 0 / 4 |

- **Kohinassa olevat k:t:** osumia on yhteensä 124–153 per k, kun odotus on 128 (128 solua, λ = 1).
- **Uusinta siemenellä 502:** g2_best toisti 218/218 solua, joista 150 on deterministisiä (määrä 2³²). current toisti 210/210 solua, joista 159 on deterministisiä.
- **Läpiajo C** ei ylittänyt kynnystä kummallakaan reitityksellä, joten sitä ei uusittu.

### F2: bittibias (N = 1e8, siemen 511)

| k | Mitä k on | g2_best: bitit \|z\| > 5,5 / suurin \|z\| | current: bitit \|z\| > 5,5 / suurin \|z\| |
|---|---|---|---|
| 1 | map119_8:n prefiksi (r = 7..7) | 58 030 / det. | 56 755 / det. |
| 2 | map119_8:n prefiksi (r = 7..6) | 44 742 / det. | 38 730 / det. |
| 3 | map119_8:n prefiksi (r = 7..5) | 5 598 / det. | 17 470 / det. |
| 4 | map119_8:n prefiksi (r = 7..4) | 0 / 4,24 | 3 124 / det. |
| 5 | map119_8:n prefiksi (r = 7..3) | 0 / 4,59 | 0 / 4,33 |
| 6 | map119_8:n prefiksi (r = 7..2) | 0 / 4,61 | 0 / 4,41 |
| 7 | map119_8:n prefiksi (r = 7..1) | 0 / 4,31 | 0 / 4,19 |
| 8 | eksakti map119_8 (A) | 0 / 4,30 | 0 / 4,43 |
| 12 | eksakti map119_12 (C) | 0 / 4,16 | 0 / 4,30 |

"det." tarkoittaa deterministisiä bittejä: ero-bitti on aina 0 tai aina 1, jolloin |z| = √N = 10 000.

### R_noise, eksaktit vahvistukset ja A:n kumoava tulkinta

| Reititys | R_noise monotoninen / ei-monotoninen | Eksakti vahvistus (F1 siemen 503, N = 2³²; F2 siemen 513, N = 1e8) | Vahvistus | A (muistio 4.2) |
|---|---|---|---|---|
| g2_best | 4 / 4 | map119_4 (r = 3..0): F1 solut ≥ 12: 0, suurin 5; F2 bitit yli: 0, suurin \|z\| 4,33 | CONFIRMED | A NOT REFUTED (this is not evidence for A) |
| current | 5 / 5 | map119_5 (r = 4..0): F1 solut ≥ 12: 0, suurin 5; F2 bitit yli: 0, suurin \|z\| 4,19 | CONFIRMED | A NOT REFUTED (this is not evidence for A) |

**Tulkinta:**
- **g2_best:** map119_8:n prefiksi k = 4 (kierrokset r = 7..4) on kohinassa. Eksakti map119_4 (r = 3..0) on myös kohinassa, joten R_noise = 4 on vahvistettu.
- **current:** prefiksi k = 5 on kohinassa, ja eksakti map119_5 vahvisti sen.
- **Mittaamatta:** pienempää eksaktia permutaatiota (map119_3 g2_best:lle, map119_4 currentille) ei ajettu, koska ennakkosääntö ei sitä vaatinut.
- **A:n tulos:** kummallakaan reitityksellä R_noise ei ylitä viittä, joten A:ta ei kumottu. Tämä ei ole näyttöä A:n puolesta (muistio 4.2), eikä mitään valintaa A:n, C:n ja D:n välillä tehdä.
- **Kohinaraja:** R_noise on näiden kahden testin kohinaraja valituilla eroilla, ei turvallisuusmarginaali.

**Ei ajettu:**
- D (F3: kaksi peräkkäistä map119_8-askelta), omistajan päätöksellä
- Hamming-paino 2 -erot
- k = 9–11.

**Lokit** (`logs/handoff/`):
- `final_prereg_verify.json`, `final_prereg_calib.json`, `final_prereg_runs.jsonl` (F1-laskennat solutasolla, F2 per k), `final_prereg_summary.json` ja `final_prereg_runs.stdout`.
- F2:n raakabittilaskennat ovat .npz-tiedostoissa. Niiden yhteiskoko on 3,1 Mt (alle 10 Mt), joten ne on commitoitu:
  - `final_prereg_f2_current_A_s511.npz`: 1155209 B, sha256 `1419717855e22c58732367df8cc4837d80cc0f5f6bb0240cee788fafab9b255f`
  - `final_prereg_f2_current_C_s511.npz`: 204889 B, sha256 `9e1b0d6a49991a6ccf3c56400f3806aed2c042b60e5bbfc4eef463a8363ba82a`
  - `final_prereg_f2_current_exact5_s513.npz`: 204889 B, sha256 `66b1eff781f43dfd998a54806e649f7dafa77082e4ef7558d5c53e199bd37198`
  - `final_prereg_f2_g2_best_A_s511.npz`: 1146993 B, sha256 `d1b969ca0045104811fd5b7de1535bd18c755d4280f5918f343271f38a374bd1`
  - `final_prereg_f2_g2_best_C_s511.npz`: 204831 B, sha256 `edd127c82cc629bb60616fa31a92d21234cdadc7719a9f1f13688723152879e3`
  - `final_prereg_f2_g2_best_exact4_s513.npz`: 199771 B, sha256 `f31787fe99faa0d63d146fc980f49699e4599b442a73146f506d9c4332b521a8`

## 17. Vaihe 3: init-ablaatio (K1, K2) ja related-key-diagnostiikka (K3) (lisäpyyntö 2026-12-24)

**Lähtökohta.** Määritelmät ovat muistiosta: 3, 4.3–4.5, 5.2, 6 ja 8. Muistion mukaan tehtävänantoa G ei ole toimitettu. SPEC.md ei ota kantaa related-key- eikä multi-key-tilanteisiin (grep: ei osumia); se määrittelee vain nonce-respecting-käytön.

Omistaja hyväksyi 2026-12-24 seuraavat:
- **2.1:** init a on yksi 0x71-kutsu, joka ajaa eksaktin map119_a:n (r = a−1..0). v0.2-init (0x71 + 0x72, 2 × map119_8) ajetaan vertailurivinä.
- **2.2:** portti 4.3 edellyttää kohinaa jokaisella a = 2..8, kun b = 8.
- **2.3:** portissa 4.4 "ei eroa" tarkoittaa, että kohinastatus on sama premixin kanssa ja ilman.
- **2.4:** kuutioiden muut bitit, avain ja AAD arvotaan per kuutio ja pidetään vakioina sen sisällä.
- **2.5:** bitti merkitään, jos se on nollasumma vähintään 29 kuutiossa 32:sta.
- **NUMS-vakiot:** SHA-256:n H0-sanat (w2 = 0x6a09e667, w3 = 0xbb67ae85, w7 = 0x3c6ef372).
- **K3** ajetaan vain diagnostiikkana, current on kontrolli, ja d = 28 rajataan asetelmiin b = 8, a ≤ 4.
- **Portin 4.5 syklihinta** kirjataan tilaan EI AJETTU.

**Putki** (SPEC.md luku 3, v0.2.0-asettelu, domain "J7077-v3"): seed, premix (jos käytössä), step(0x71) eksaktilla map119_a:lla, S[32:64] ^= K, 16 tavun AAD, 0x01-täyte kohtaan S[16] ja step(0x74) eksaktilla map119_b:llä. Tuloste on ensimmäinen avainvirtalohko S[0:32] eli 256 bittiä.

**Vaihtoehdot ja asetelmat** (61 per reititys):
- **V0:** premix päällä, nollasanat (v0.2.0) – a = 1..8 × b ∈ {1, 2, 8}.
- **V1:** premix pois, nollasanat – a = 1..8 × b ∈ {1, 2, 8}.
- **V2:** premix päällä, NUMS-sanat – a = 1..4 × b ∈ {1, 2, 8}.
- **v02_b8:** v0.2-init vertailurivinä.

**Kokeet ja kynnykset** (`PREREG` tiedostossa `src/init_prereg.py`, commit 00cf8ed ennen yhtään ajoa):
- **K1 nonce-kuutiot:** siemen 601. Joka d:lle on 32 peräkkäistä ja 32 satunnaista kuutiota, ja samat kuutiot käytetään kaikissa asetelmissa.
  - d = 20 ja 24 ajetaan kaikissa asetelmissa, d = 28 vain asetelmissa b = 8, a ≤ 4.
  - Kuutio on kohinan ulkopuolella, jos nollasummabittejä on alle 92 tai yli 164 (128 ± 36, 4,5σ).
  - Bitti merkitään, jos se on nollasumma vähintään 29 kuutiossa 32:sta.
  - Kuutiopaikkajoukko on kohinassa, jos yhtään kuutiota ei ole kohinan ulkopuolella eikä yhtään bittiä ole merkitty.
- **K2 nonce-differentiaalit:** 96 yhden bitin eroa, N = 1e7 per ero, siemen 611. Bitti on kohinan ulkopuolella, jos |z| > 5,5.
- **K3 related-key (diagnostiikka, ei portti):** 16 eroa (avainsana × {MSB, LSB}), joissa ero vaikuttaa avaimen molempiin käyttökohtiin. N = 1e7, siemen 621. Asetelmat: V0 ja V1 arvoilla a = 1..4 sekä v02.

**Tarkistus ennen ajoja** (`init_prereg_verify.json`, puhdas työpuu): 37/37 tarkistusta meni läpi.
- **v0.2.0-ankkuri:**
  - **KAT-vektori:** GPU:n avainvirta = CT[0:32] ^ PT[0:32] KAT-tiedoston vektorille, jossa |AD| = 16 ja |PT| ≥ 32. Tiedostossa on vain yksi tällainen vektori, mikä on rajoite.
  - **Python-referenssi:** `ref/plaque256_ref.py seal(K, N, AD16, 0³²)` vastaa sekä GPU:ta että numpy-mallia 256 satunnaisella syötteellä.
  - **Referenssin oma tarkistus:** sama referenssi antaa koko KAT-tiedoston 1 089 vektoria oikein.
- **Erillinen numpy-putki** vastaa GPU:ta kaikissa 61 asetelmassa molemmilla reitityksillä (512 syötettä).
- **Laskennat:** differentiaali- ja kuutiolaskennat (d = 8 ja 10) vastaavat CPU:ta, ja pilkottu ajo antaa saman tuloksen kuin pilkkomaton.

**Kalibrointi** (`init_prereg_calib.json`, siemen 9002, pelkkä ajanotto): K1 d=24 V0 a=8 b=8 (64 cubes): 16,17 s; K1 d=28 V0 a=4 b=8 (64 cubes): 216,66 s; K2 V0 a=8 b=8 N=1e6: 3,30 s. Kahden reitityksen arvio oli 129,0 min, mutta ajot veivät todellisuudessa 50,1 min, eli arvio oli yläkanttiin.

**Ajot.** Komento oli `$PY cryptanalysis/v03_routing/src/init_prereg.py run`, joka ajaa myös yhteenvedon. Ajoja oli 440, ja ne tehtiin commitista 00cf8ed puhtaalla työpuulla. Ytimen sha256 on 95f3e632… ja ajurin 62063764…. GPU oli NVIDIA GeForce RTX 3060 Laptop GPU.

### Porttiarviot (ennalta kirjatut säännöt; portit arvioidaan g2_best:llä, current raportoidaan tiedoksi)

| Portti | g2_best (lukittu) | current (kontrolli) |
|---|---|---|
| 4.3 init-yhdistys (V0, b = 8, a = 2..8: K1 d = 24 molemmat paikkajoukot ja K2 kohinassa) | **PASS** | PASS |
| 4.4 premix (V0 vs. V1, a = 1..4, b ∈ {1, 2, 8}) | **ERO → premix pidetään**: 1 ero (a = 1, b = 2, K1 d = 24 peräkkäiset; V0 kohinassa, V1 ei) | EI EROA → premixin voi poistaa portin 4.4 mukaan |
| 4.5 nollasanojen vakiot (V0 vs. V2) | **FAIL** (ablaatio-osa: 1 huononnus, a = 2, b = 1, K1 d = 24 peräkkäiset). **Syklihinta EI AJETTU.** | ablaatio-osa täyttyy; portti KESKEN, syklihinta EI AJETTU |

- **4.3, PASS:** yhdistetty init (yksi 8 kierroksen 0x71-kutsu) täyttää portin 4.3 molemmilla reitityksillä. Mitään ei kuitenkaan lukita ilman omistajan päätöstä.

**Hauraus: g2_best:n 4.4- ja 4.5-tulokset ratkeavat yhden kuution varassa alueella a + b = 3.** Tulokset ovat ennalta kirjattujen sääntöjen mukaisia, eikä niitä ole muutettu.
- **4.4:n ero:** V1_a1_b2:ssa peräkkäisistä kuutioista yksi 32:sta on kohinan ulkopuolella. Sen nollasummabittien määrä on 91, kun alaraja on 92.
- **4.5:n huononnus:** V2_a2_b1:ssä peräkkäisistä kuutioista yksi on kohinan ulkopuolella, nollasummabittejä 88.
- **Ero näkyy vain peräkkäisillä kuutiopaikoilla.** Samoissa asetelmissa myös V0 on jo kohinan ulkopuolella satunnaisilla kuutiopaikoilla: V0_a1_b2 (181 nollasummabittiä) ja V0_a2_b1 (185). Lisäksi K2 on kohinan ulkopuolella kaikissa vaihtoehdoissa (noin 1 200–1 507 bittiä yli kynnyksen).
- **Alue a + b = 3 on siis rajatapausalue,** jossa kaikki vaihtoehdot näyttävät rakennetta, ja yksittäinen rajakuutio ratkaisee kohinastatuksen eron.

**Yhtenevä kohinaraja a + b ≥ 4 (g2_best).**
- Kun a + b ≥ 4, kaikki vaihtoehdot V0, V1 ja V2 ovat kohinassa kaikissa K1-testeissä (d = 20 ja 24, d = 28 siellä missä ajettu) ja K2:ssa. Myös v02_b8 on kohinassa.
- Kohinan ulkopuolella ovat vain asetelmat a1_b1, a1_b2 ja a2_b1.
- currentilla vastaava raja on a + b ≥ 5: lisäksi a2_b2 ja a3_b1 ovat kohinan ulkopuolella kaikissa vaihtoehdoissa.

Muut havainnot:
- **d = 28** (b = 8, a ≤ 4) on kohinassa kaikissa asetelmissa molemmilla reitityksillä.
- **K3 (diagnostiikka):** g2_best on kohinan ulkopuolella vain, kun a + b ≤ 3. current on kohinan ulkopuolella, kun a + b ≤ 4. Muuten molemmat ovat kohinassa, myös v02_b8. K3 ei ratkaise mitään porttia (muistio 6).
- **currentin yksittäinen K2-bitti:** asetelmassa V1_a5_b8 yksi bitti ylitti kynnyksen (|z| = 5,56, nonce-bitti 62). Perhetason väärien hälytysten odotus on noin 1e-3 per asetelma, ja asetelmia on 122. Bitti ei vaikuta portteihin.

### g2_best: asetelmakohtaiset tulokset

Lihavoitu solu on kohinan ulkopuolella.

| Asetelma | K1 d = 20 (peräkk.; satunn.): mediaani / kuutiot ulkona / merkityt bitit | K1 d = 24 | K1 d = 28 | K2 suurin \|z\| / bitit yli / erot yli | K3 (diagn.) suurin \|z\| / bitit yli / erot yli |
|---|---|---|---|---|---|
| V0_a1_b1 | **208 / 26 / 94**; **224 / 32 / 192** | **202 / 28 / 90**; **222 / 32 / 192** | – | **3162,3 / 13906 / 96** | **3162,3 / 1168 / 16** |
| V0_a1_b2 | 132 / 0 / 0; **127 / 2 / 0** | 130 / 0 / 0; **126 / 1 / 0** | – | **84,7 / 1498 / 50** | **3162,3 / 250 / 8** |
| V0_a1_b8 | 130 / 0 / 0; 126 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 130 / 0 / 0 | 4,2 / 0 / 0 | 3,4 / 0 / 0 |
| V0_a2_b1 | 126 / 0 / 0; **133 / 2 / 0** | 128 / 0 / 0; **129 / 1 / 0** | – | **84,8 / 1507 / 50** | **83,5 / 155 / 6** |
| V0_a2_b2 | 126 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 124 / 0 / 0 | – | 4,3 / 0 / 0 | 3,9 / 0 / 0 |
| V0_a2_b8 | 130 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | 4,4 / 0 / 0 | 3,8 / 0 / 0 |
| V0_a3_b1 | 128 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | – | 4,1 / 0 / 0 | 3,5 / 0 / 0 |
| V0_a3_b2 | 128 / 0 / 0; 130 / 0 / 0 | 127 / 0 / 0; 132 / 0 / 0 | – | 4,0 / 0 / 0 | 3,8 / 0 / 0 |
| V0_a3_b8 | 126 / 0 / 0; 127 / 0 / 0 | 129 / 0 / 0; 124 / 0 / 0 | 126 / 0 / 0; 130 / 0 / 0 | 4,7 / 0 / 0 | 4,0 / 0 / 0 |
| V0_a4_b1 | 128 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | – | 4,4 / 0 / 0 | 4,6 / 0 / 0 |
| V0_a4_b2 | 128 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 131 / 0 / 0 | – | 4,1 / 0 / 0 | 4,1 / 0 / 0 |
| V0_a4_b8 | 130 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 125 / 0 / 0 | 3,9 / 0 / 0 | 3,6 / 0 / 0 |
| V0_a5_b1 | 126 / 0 / 0; 131 / 0 / 0 | 128 / 0 / 0; 125 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V0_a5_b2 | 128 / 0 / 0; 130 / 0 / 0 | 126 / 0 / 0; 127 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V0_a5_b8 | 128 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V0_a6_b1 | 126 / 0 / 0; 129 / 0 / 0 | 126 / 0 / 0; 128 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V0_a6_b2 | 127 / 0 / 0; 126 / 0 / 0 | 125 / 0 / 0; 126 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V0_a6_b8 | 127 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V0_a7_b1 | 127 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | – | 3,6 / 0 / 0 | – |
| V0_a7_b2 | 125 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V0_a7_b8 | 130 / 0 / 0; 129 / 0 / 0 | 129 / 0 / 0; 127 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V0_a8_b1 | 130 / 0 / 0; 128 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V0_a8_b2 | 131 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V0_a8_b8 | 124 / 0 / 0; 128 / 0 / 0 | 126 / 0 / 0; 127 / 0 / 0 | – | 3,8 / 0 / 0 | – |
| V1_a1_b1 | **208 / 25 / 80**; **224 / 32 / 192** | **206 / 26 / 97**; **222 / 32 / 192** | – | **3162,3 / 12387 / 96** | **3162,3 / 2216 / 16** |
| V1_a1_b2 | 130 / 0 / 0; **124 / 2 / 0** | **130 / 1 / 0**; **128 / 1 / 0** | – | **83,2 / 1200 / 44** | **3162,3 / 254 / 6** |
| V1_a1_b8 | 128 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | 130 / 0 / 0; 125 / 0 / 0 | 4,2 / 0 / 0 | 3,6 / 0 / 0 |
| V1_a2_b1 | 126 / 0 / 0; **130 / 3 / 0** | 128 / 0 / 0; **125 / 3 / 0** | – | **86,0 / 1300 / 52** | **3162,3 / 284 / 5** |
| V1_a2_b2 | 128 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,3 / 0 / 0 | 3,5 / 0 / 0 |
| V1_a2_b8 | 128 / 0 / 0; 127 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | 4,2 / 0 / 0 | 4,2 / 0 / 0 |
| V1_a3_b1 | 128 / 0 / 0; 126 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 4,2 / 0 / 0 | 3,3 / 0 / 0 |
| V1_a3_b2 | 128 / 0 / 0; 129 / 0 / 0 | 128 / 0 / 0; 129 / 0 / 0 | – | 5,1 / 0 / 0 | 3,7 / 0 / 0 |
| V1_a3_b8 | 128 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | 4,1 / 0 / 0 | 3,8 / 0 / 0 |
| V1_a4_b1 | 131 / 0 / 0; 128 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | – | 3,9 / 0 / 0 | 3,8 / 0 / 0 |
| V1_a4_b2 | 129 / 0 / 0; 129 / 0 / 0 | 128 / 0 / 0; 129 / 0 / 0 | – | 3,7 / 0 / 0 | 4,1 / 0 / 0 |
| V1_a4_b8 | 131 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | 125 / 0 / 0; 128 / 0 / 0 | 4,5 / 0 / 0 | 3,7 / 0 / 0 |
| V1_a5_b1 | 129 / 0 / 0; 127 / 0 / 0 | 126 / 0 / 0; 128 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V1_a5_b2 | 132 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V1_a5_b8 | 126 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V1_a6_b1 | 130 / 0 / 0; 129 / 0 / 0 | 125 / 0 / 0; 128 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V1_a6_b2 | 130 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V1_a6_b8 | 125 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 129 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V1_a7_b1 | 128 / 0 / 0; 126 / 0 / 0 | 130 / 0 / 0; 129 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V1_a7_b2 | 129 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V1_a7_b8 | 124 / 0 / 0; 128 / 0 / 0 | 129 / 0 / 0; 126 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V1_a8_b1 | 126 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V1_a8_b2 | 130 / 0 / 0; 127 / 0 / 0 | 129 / 0 / 0; 127 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V1_a8_b8 | 128 / 0 / 0; 124 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V2_a1_b1 | **214 / 26 / 97**; **225 / 32 / 192** | **208 / 27 / 93**; **224 / 32 / 192** | – | **3162,3 / 13927 / 96** | – |
| V2_a1_b2 | 126 / 0 / 0; **132 / 2 / 0** | 124 / 0 / 0; **125 / 1 / 0** | – | **83,6 / 1505 / 50** | – |
| V2_a1_b8 | 128 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 125 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | 3,9 / 0 / 0 | – |
| V2_a2_b1 | 128 / 0 / 0; **130 / 2 / 0** | **128 / 1 / 0**; **124 / 1 / 0** | – | **84,4 / 1505 / 50** | – |
| V2_a2_b2 | 127 / 0 / 0; 131 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V2_a2_b8 | 129 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 132 / 0 / 0 | 4,0 / 0 / 0 | – |
| V2_a3_b1 | 128 / 0 / 0; 128 / 0 / 0 | 131 / 0 / 0; 128 / 0 / 0 | – | 3,7 / 0 / 0 | – |
| V2_a3_b2 | 127 / 0 / 0; 128 / 0 / 0 | 125 / 0 / 0; 128 / 0 / 0 | – | 5,1 / 0 / 0 | – |
| V2_a3_b8 | 130 / 0 / 0; 126 / 0 / 0 | 127 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | 4,2 / 0 / 0 | – |
| V2_a4_b1 | 130 / 0 / 0; 130 / 0 / 0 | 127 / 0 / 0; 127 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V2_a4_b2 | 129 / 0 / 0; 126 / 0 / 0 | 129 / 0 / 0; 130 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V2_a4_b8 | 128 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 125 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | 4,5 / 0 / 0 | – |
| v02_b8 | 128 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | – | 4,8 / 0 / 0 | 4,1 / 0 / 0 |

### current (kontrolli): asetelmakohtaiset tulokset

| Asetelma | K1 d = 20 (peräkk.; satunn.): mediaani / kuutiot ulkona / merkityt bitit | K1 d = 24 | K1 d = 28 | K2 suurin \|z\| / bitit yli / erot yli | K3 (diagn.) suurin \|z\| / bitit yli / erot yli |
|---|---|---|---|---|---|
| V0_a1_b1 | **214 / 29 / 126**; **240 / 32 / 224** | **212 / 29 / 129**; **241 / 32 / 224** | – | **3162,3 / 16074 / 96** | **3162,3 / 1587 / 16** |
| V0_a1_b2 | **165 / 16 / 41**; **179 / 31 / 96** | **161 / 15 / 40**; **176 / 31 / 96** | – | **3162,3 / 8044 / 96** | **3162,3 / 532 / 8** |
| V0_a1_b8 | 127 / 0 / 0; 128 / 0 / 0 | 129 / 0 / 0; 128 / 0 / 0 | 127 / 0 / 0; 128 / 0 / 0 | 4,3 / 0 / 0 | 3,5 / 0 / 0 |
| V0_a2_b1 | **164 / 15 / 41**; **177 / 30 / 96** | **166 / 17 / 44**; **174 / 31 / 96** | – | **3162,3 / 8073 / 96** | **3162,3 / 534 / 8** |
| V0_a2_b2 | **142 / 0 / 10**; **144 / 0 / 32** | **141 / 0 / 6**; **144 / 0 / 32** | – | **3162,3 / 2738 / 65** | **3162,3 / 122 / 4** |
| V0_a2_b8 | 128 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 132 / 0 / 0 | 127 / 0 / 0; 128 / 0 / 0 | 4,1 / 0 / 0 | 3,8 / 0 / 0 |
| V0_a3_b1 | **142 / 0 / 12**; **143 / 0 / 32** | **140 / 0 / 9**; **141 / 0 / 32** | – | **3162,3 / 2732 / 65** | **3162,3 / 122 / 4** |
| V0_a3_b2 | 130 / 0 / 0; 127 / 0 / 0 | 131 / 0 / 0; 131 / 0 / 0 | – | 3,9 / 0 / 0 | 3,5 / 0 / 0 |
| V0_a3_b8 | 126 / 0 / 0; 126 / 0 / 0 | 126 / 0 / 0; 132 / 0 / 0 | 134 / 0 / 0; 132 / 0 / 0 | 4,1 / 0 / 0 | 3,8 / 0 / 0 |
| V0_a4_b1 | 126 / 0 / 0; 127 / 0 / 0 | 129 / 0 / 0; 128 / 0 / 0 | – | 4,2 / 0 / 0 | 3,7 / 0 / 0 |
| V0_a4_b2 | 127 / 0 / 0; 130 / 0 / 0 | 129 / 0 / 0; 129 / 0 / 0 | – | 4,1 / 0 / 0 | 3,6 / 0 / 0 |
| V0_a4_b8 | 128 / 0 / 0; 130 / 0 / 0 | 131 / 0 / 0; 124 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | 4,0 / 0 / 0 | 3,9 / 0 / 0 |
| V0_a5_b1 | 128 / 0 / 0; 128 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V0_a5_b2 | 130 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 133 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V0_a5_b8 | 125 / 0 / 0; 126 / 0 / 0 | 130 / 0 / 0; 125 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V0_a6_b1 | 129 / 0 / 0; 130 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 4,5 / 0 / 0 | – |
| V0_a6_b2 | 126 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 125 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V0_a6_b8 | 128 / 0 / 0; 132 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V0_a7_b1 | 126 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V0_a7_b2 | 128 / 0 / 0; 129 / 0 / 0 | 125 / 0 / 0; 128 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V0_a7_b8 | 126 / 0 / 0; 129 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V0_a8_b1 | 130 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V0_a8_b2 | 129 / 0 / 0; 128 / 0 / 0 | 126 / 0 / 0; 128 / 0 / 0 | – | 4,5 / 0 / 0 | – |
| V0_a8_b8 | 128 / 0 / 0; 128 / 0 / 0 | 127 / 0 / 0; 132 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V1_a1_b1 | **216 / 28 / 117**; **242 / 32 / 224** | **209 / 28 / 128**; **240 / 32 / 224** | – | **3162,3 / 14900 / 96** | **3162,3 / 2140 / 16** |
| V1_a1_b2 | **166 / 16 / 43**; **177 / 31 / 96** | **160 / 13 / 43**; **179 / 32 / 96** | – | **3162,3 / 7467 / 96** | **3162,3 / 830 / 12** |
| V1_a1_b8 | 127 / 0 / 0; 127 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | 4,6 / 0 / 0 | 3,9 / 0 / 0 |
| V1_a2_b1 | **162 / 14 / 44**; **178 / 32 / 96** | **164 / 15 / 42**; **176 / 32 / 96** | – | **3162,3 / 7513 / 96** | **3162,3 / 894 / 12** |
| V1_a2_b2 | **140 / 0 / 9**; **145 / 0 / 32** | **142 / 0 / 9**; **144 / 0 / 32** | – | **3162,3 / 2491 / 64** | **3162,3 / 189 / 6** |
| V1_a2_b8 | 129 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | 123 / 0 / 0; 128 / 0 / 0 | 4,2 / 0 / 0 | 3,6 / 0 / 0 |
| V1_a3_b1 | **141 / 0 / 11**; **142 / 0 / 32** | **140 / 0 / 8**; **141 / 0 / 32** | – | **3162,3 / 2487 / 64** | **3162,3 / 206 / 7** |
| V1_a3_b2 | 127 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,5 / 0 / 0 | 3,7 / 0 / 0 |
| V1_a3_b8 | 130 / 0 / 0; 128 / 0 / 0 | 127 / 0 / 0; 129 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | 4,1 / 0 / 0 | 4,1 / 0 / 0 |
| V1_a4_b1 | 128 / 0 / 0; 125 / 0 / 0 | 130 / 0 / 0; 130 / 0 / 0 | – | 4,3 / 0 / 0 | 3,3 / 0 / 0 |
| V1_a4_b2 | 128 / 0 / 0; 125 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 3,9 / 0 / 0 | 3,9 / 0 / 0 |
| V1_a4_b8 | 126 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 129 / 0 / 0 | 130 / 0 / 0; 129 / 0 / 0 | 4,1 / 0 / 0 | 4,1 / 0 / 0 |
| V1_a5_b1 | 130 / 0 / 0; 126 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V1_a5_b2 | 126 / 0 / 0; 130 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V1_a5_b8 | 130 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | – | **5,6 / 1 / 1** | – |
| V1_a6_b1 | 127 / 0 / 0; 129 / 0 / 0 | 126 / 0 / 0; 129 / 0 / 0 | – | 3,9 / 0 / 0 | – |
| V1_a6_b2 | 124 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V1_a6_b8 | 127 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V1_a7_b1 | 126 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 126 / 0 / 0 | – | 4,3 / 0 / 0 | – |
| V1_a7_b2 | 128 / 0 / 0; 130 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V1_a7_b8 | 130 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 130 / 0 / 0 | – | 4,4 / 0 / 0 | – |
| V1_a8_b1 | 130 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V1_a8_b2 | 126 / 0 / 0; 128 / 0 / 0 | 129 / 0 / 0; 132 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V1_a8_b8 | 125 / 0 / 0; 128 / 0 / 0 | 128 / 0 / 0; 129 / 0 / 0 | – | 4,0 / 0 / 0 | – |
| V2_a1_b1 | **214 / 28 / 113**; **240 / 32 / 224** | **213 / 29 / 139**; **240 / 32 / 224** | – | **3162,3 / 16083 / 96** | – |
| V2_a1_b2 | **164 / 16 / 44**; **178 / 31 / 96** | **162 / 14 / 44**; **177 / 29 / 96** | – | **3162,3 / 8044 / 96** | – |
| V2_a1_b8 | 128 / 0 / 0; 126 / 0 / 0 | 127 / 0 / 0; 128 / 0 / 0 | 126 / 0 / 0; 131 / 0 / 0 | 4,1 / 0 / 0 | – |
| V2_a2_b1 | **165 / 16 / 49**; **176 / 29 / 96** | **160 / 15 / 40**; **178 / 31 / 96** | – | **3162,3 / 8075 / 96** | – |
| V2_a2_b2 | **142 / 0 / 11**; **144 / 0 / 32** | **140 / 0 / 11**; **146 / 0 / 32** | – | **3162,3 / 2739 / 65** | – |
| V2_a2_b8 | 128 / 0 / 0; 125 / 0 / 0 | 129 / 0 / 0; 126 / 0 / 0 | 130 / 0 / 0; 126 / 0 / 0 | 4,2 / 0 / 0 | – |
| V2_a3_b1 | **137 / 0 / 9**; **142 / 0 / 32** | **139 / 0 / 7**; **144 / 1 / 32** | – | **3162,3 / 2735 / 65** | – |
| V2_a3_b2 | 128 / 0 / 0; 130 / 0 / 0 | 128 / 0 / 0; 127 / 0 / 0 | – | 4,2 / 0 / 0 | – |
| V2_a3_b8 | 127 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | 127 / 0 / 0; 131 / 0 / 0 | 3,8 / 0 / 0 | – |
| V2_a4_b1 | 127 / 0 / 0; 130 / 0 / 0 | 124 / 0 / 0; 129 / 0 / 0 | – | 4,1 / 0 / 0 | – |
| V2_a4_b2 | 126 / 0 / 0; 131 / 0 / 0 | 129 / 0 / 0; 130 / 0 / 0 | – | 4,5 / 0 / 0 | – |
| V2_a4_b8 | 129 / 0 / 0; 126 / 0 / 0 | 128 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 129 / 0 / 0 | 4,2 / 0 / 0 | – |
| v02_b8 | 128 / 0 / 0; 128 / 0 / 0 | 130 / 0 / 0; 128 / 0 / 0 | – | 4,2 / 0 / 0 | 4,0 / 0 / 0 |

**Ei ajettu:**
- portin 4.5 syklihinta (Pico-mittaus)
- muuta kuin v0.2.0:n IV-asettelua ja domain-literaalia, koska v0.3:n IV:tä ei ole päätetty
- premix pois + NUMS -yhdistelmää
- related-key-tavoitepäätöstä (muistio 23: Auki).

Raportti ei lukitse init-rakennetta eikä tee turvallisuusväitteitä.

**Lokit** (`logs/handoff/`):
- `init_prereg_verify.json`, `init_prereg_calib.json`, `init_prereg_runs.jsonl` (kuutiokohtaiset nollasummat ja XOR-summat, differentiaalien suurin |z| per ero), `init_prereg_summary.json` ja `init_prereg_runs.stdout`
- K2- ja K3-raakabittilaskennat:
  - `init_prereg_k2_current_bc.npz`: 3140153 B, sha256 `fbb8d9483b149f3dcb28062a9e62f271f8f16eb7977474db3d9440db62104a92`
  - `init_prereg_k2_g2_best_bc.npz`: 3127344 B, sha256 `e5d7178de214ce526eab2193bd3c83582e1d73b5dd56d3da73fab410f3a3ce96`
  - `init_prereg_k3_current_bc.npz`: 215147 B, sha256 `762ba386410b8487df77ac9595b59dff456375dac71273b3abc93a5861ccdbe0`
  - `init_prereg_k3_g2_best_bc.npz`: 213474 B, sha256 `11addba7cb1ce1add8eae13c2ece362e1c0e05bea5537d345cd3a54c9dfaac74`

## 18. Korjattu sanatason MILP {0, M, G} (commit faea226, lisäpyyntö 2026-12-24)

**Rajaukset (lue ensin):**
- Malli on sanatason kolmiluokka-abstraktio: 0 = ei eroa, M = 0x80000000, G = yleinen ero. Bittitason ehdot G:n sisällä on relaksoitu.
- Luvut ovat eksakteja vain tässä abstraktiossa: aktiivisten ei-MSB-rivien määrä (`rows`) ja sanakumoutumisten määrä (`cancels`). Kumoutumiselle ei anneta bittikustannusta eikä todennäköisyyttä, eikä raportti tee bittitason todennäköisyys- tai turvallisuusväitteitä.
- Suodattimet 1–6 ja kumoutumisluokitus (a/b/c/d_cancel) ovat pohjaskriptin (`cryptanalysis/v03_realistic_milp.py`, b913db8) mukaiset, eikä niitä ole tässä erikseen todennettu kierrosfunktiota vasten.
- Ajastinpoikkeama: solun R = 5 cur_fin(A) kestoksi on lokissa kirjattu −2,552 s (todennäköisesti WSL:n kellohyppy). Status on HiGHS-koodi 2 (INFEAS), joten poikkeama ei vaikuta tulokseen.

**Skripti** `src/v03_realistic_milp.py` (commit faea226) perustuu kolmannen agentin skriptiin b913db8 neljällä korjauksella:
1. Kovakoodattu 1 → 1-rajoitus `((1, 1), (2, 2))` poistettu (pohjaskriptissä rivit 43–47; pyynnössä mainittu rivit 56–60, sisältö sama). Siirtymä (0,0,0,M) → (M,0,0,0) (d → a′) on mukana.
2. `is_zero_cost` on täsmälleen typistetyt todennäköisyyden 1 siirtymät (0,M,0,0) → (0,M,M,G) ja (0,M,M,0) → (0,M,0,0).
3. Rajoitematriisi on `scipy.sparse.csc_matrix`.
4. Status erotellaan: 0 = OPT, 2 = INFEAS, muut = T/O; aikakatkaisua ei koskaan tulosteta INFEAS:na.

Pohjaskriptin taulukko (`cryptanalysis/EXP171_V03_MILP_FINAL.md`) on laskettu ilman korjauksia 1 ja 2, eikä se ole vertailukelpoinen tämän kohdan kanssa.

**Ajo** (AJETTU, hakemistosta `cryptanalysis/v03_routing`): `~/.venvs/cuda-backends/bin/python -P src/v03_realistic_milp.py --time-limit 120 --log logs/handoff/realistic_milp_runs.jsonl > logs/handoff/realistic_milp_runs.stdout 2>&1`. HEAD faea226, puhdas työpuu (`dirty=False`), scipy 1.18.1 (HiGHS), aikaraja 120 s/kutsu. Deterministinen, ei siementä. Kokonaisaika 643,07 s.

- Siirtymiä (nollasta poikkeavia): 948, joista kumoutumattomia 392. d → a′ mukana: True.
- Kaikki 48 kutsua päättyivät statukseen OPT tai INFEAS; T/O-soluja 0.

**Sarakkeet:** gen = yleinen polku (syöte-ero ≠ 0 missä tahansa sanassa); fin = final-väärennysrajaus (syöte-ero ⊆ w0..w7, ≠ 0; w8..w15 = 0 syötteessä ja tulosteessa). A = kumoutumiset kielletty, minimoidaan `rows`. B = kumoutumiset sallittu, leksikografinen minimi (`cancels`, sitten `rows`), merkintä `rows+cancels c`.

| R | g2_gen(A) | cur_gen(A) | g2_fin(A) | cur_fin(A) | g2_fin(B) | cur_fin(B) |
|--:|--:|--:|--:|--:|--:|--:|
| 1 | 0 | 0 | 0 | 0 | 0+0c | 0+0c |
| 2 | 1 | 1 | INFEAS | INFEAS | 1+1c | 2+1c |
| 3 | 4 | 4 | INFEAS | INFEAS | 2+3c | 3+3c |
| 4 | 8 | 8 | INFEAS | INFEAS | 3+4c | 10+4c |
| 5 | 12 | 12 | INFEAS | INFEAS | 12+4c | 15+4c |
| 6 | 16 | 16 | INFEAS | INFEAS | 16+4c | 18+4c |
| 7 | 20 | 20 | INFEAS | INFEAS | 20+4c | 18+5c |
| 8 | 24 | 24 | INFEAS | INFEAS | 24+4c | 22+5c |

Havainnot (vain raakaluvut):
- gen(A): sama molemmilla reitityksillä, 0, 1, 4, 8, 12, 16, 20, 24.
- fin(A): INFEAS molemmilla kaikilla R = 2..8.
- fin(B), R = 8: g2_best 24 riviä ja 4 kumoutumista, current 22 riviä ja 5 kumoutumista. R = 4: g2_best 3+4c, current 10+4c.

**R = 8 -optimipolut** (lokista `realistic_milp_runs.stdout` sellaisenaan; sanat w0..w15 neljän rivin ryhminä, rivisiirtymät `in->out(r<rows>,c<cancels>)`). Optimipolku ei ole yksikäsitteinen; tämä on HiGHS:n palauttama.

g2_fin(B):
```
  rows=24 cancels=4
  r=0: .... | .MM. | .... | ....   ....->....(r0,c0)  .MM.->.M..(r0,c0)  ....->....(r0,c0)  ....->....(r0,c0)
  r=1: .... | .... | ...M | ....   ....->....(r0,c0)  ....->....(r0,c0)  ...M->MMMM(r1,c0)  ....->....(r0,c0)
  r=2: ..M. | M... | .M.. | ...M   ..M.->..MM(r1,c0)  M...->MMMM(r1,c0)  .M..->.MMG(r0,c0)  ...M->MMMG(r1,c0)
  r=3: MM.M | GMM. | GM.M | MMMM   MM.M->.GGM(r1,c0)  GMM.->GM.G(r1,c0)  GM.M->GMMM(r1,c0)  MMMM->.GGM(r1,c0)
  r=4: GGGG | MGGG | MM.M | M..M   GGGG->MGGM(r1,c0)  MGGG->GMGM(r1,c0)  MM.M->.GGM(r1,c0)  M..M->.GGG(r1,c0)
  r=5: MG.G | MGGG | GGMM | MG.G   MG.G->GMMG(r1,c0)  MGGG->GMGM(r1,c0)  GGMM->GM.M(r1,c0)  MG.G->GMMM(r1,c0)
  r=6: MMGM | MMGM | M.GM | GGGM   MMGM->.GMM(r1,c0)  MMGM->.GGM(r1,c0)  M.GM->.MGG(r1,c0)  GGGM->GMGG(r1,c0)
  r=7: MM.M | GG.G | GG.G | MGGM   MM.M->.GG.(r1,c1)  GG.G->G..G(r1,c1)  GG.G->G..G(r1,c1)  MGGM->.GG.(r1,c1)
  r=8: GGGG | GGGG | .... | ....   [output; w8..w15 = 0 in final mode]
```
Kaikki neljä kumoutumista ovat viimeisellä kierroksella (r = 7), yksi kullakin rivillä.

cur_fin(B):
```
  rows=22 cancels=5
  r=0: .MM. | .... | .... | ....   .MM.->.M..(r0,c0)  ....->....(r0,c0)  ....->....(r0,c0)  ....->....(r0,c0)
  r=1: M... | .... | .... | ....   M...->MMMM(r1,c0)  ....->....(r0,c0)  ....->....(r0,c0)  ....->....(r0,c0)
  r=2: M... | ...M | ..M. | .M..   M...->MGGG(r1,c0)  ...M->MMMM(r1,c0)  ..M.->..MG(r1,c0)  .M..->.MMG(r0,c0)
  r=3: GMG. | MMGM | .MGM | MGM.   GMG.->GGGM(r1,c0)  MMGM->.MGG(r1,c0)  .MGM->MMGM(r1,c0)  MGM.->MM.M(r1,c0)
  r=4: GGMM | MGMG | M.M. | MGGM   GGMM->GM.G(r1,c0)  MGMG->GGGG(r1,c0)  M.M.->MGGM(r1,c0)  MGGM->.MGM(r1,c0)
  r=5: MGM. | GGMG | GGGG | M.GM   MGM.->M.MM(r1,c1)  GGMG->GM.M(r1,c0)  GGGG->MGMG(r1,c0)  M.GM->.MGM(r1,c0)
  r=6: ..G. | MMMM | GGMG | MMMM   ..G.->..GM(r1,c0)  MMMM->..M.(r1,c2)  GGMG->M.MM(r1,c1)  MMMM->.M.M(r1,c0)
  r=7: .MM. | .MM. | ..M. | MG.M   .MM.->.M..(r0,c0)  .MM.->.M..(r0,c0)  ..M.->..MM(r1,c0)  MG.M->...M(r1,c1)
  r=8: M.M. | MMM. | .... | ....   [output; w8..w15 = 0 in final mode]
```
Kumoutumiset: r = 5 yksi, r = 6 kolme (MMMM->..M. kaksi, GGMG->M.MM yksi), r = 7 yksi.

g2_fin(A) ja cur_fin(A), R = 8: INFEAS, ei polkua.

**Ei ajettu:** bittitason todennäköisyysmallia, kumoutumisten bittikustannuksia tai polkujen bittitason toteutettavuustarkistusta.

**Lokit** (`logs/handoff/`):
- `realistic_milp_runs.jsonl`: meta ja solukohtaiset statukset, ajat, mallin koko ja OPT-polut; sha256 `c6eb1323e91fab4df73bce80473ff557c602fca2230872387bde9039e29a5fd4`
- `realistic_milp_runs.stdout`: taulukko ja R = 8 -polut; sha256 `7a0a187e6ce5f2186188dac46ad66aea5a5f87cdd374fcc9d0efb5edfb992328`
