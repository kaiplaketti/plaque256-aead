# PLAQUE-256 v0.4.0 (V04_Y2): kierros 5–6, raportti

Kohde on lukittu V04_Y2 (`ref/plaque256_ref.py`, SPEC.md luku 2) ja
reititys `g2_best`. Säännöt ovat tiedostossa `PREREG.md`. **Tämä ei ole
turvallisuustodiste.**

| | commit |
|---|---|
| Esirekisteröinti ja harnessit (ennen täysimittaisia ajoja) | `794269762e4dc6da53d100c72701204a18b360d3` |
| Ajot (`logs/commit_{build,A,B}.txt`) | sama `7942697` |
| Tulokset, lokit ja tämä raportti | seuraava commit `7942697`:n jälkeen haarassa `v0.4-dev` |

Ennen ajoja `check_ref.py` oli OK molemmille binääreille. Tarkistettiin
permutaatio ja käänteispermutaatio R = 1..12 ref:iä vastaan
(q1 ⊕ q2 = 0), 48 + 48 vektoria ja 3 072 edestakaista muunnosta, 0 virhettä.

## 1. Esirekisteröidyt tulokset

### 1.1 Testi A: vakiorotaatiodifferentiaalit

216 eroa (128 XOR-ero alimmissa biteissä ja 88 modulaarista
`cd±`/`ab±`-eroa), N = 2^23 paria / ero / R.

| R | rooli | bitit yli 5,345 | suurin \|z\| | nollasanasolut ≥ 2 | A3 |
|--:|---|--:|--:|--:|---|
| 2 | putkikontrolli | 27 761 | – (Pr = 1 -bittejä) | 826 | – |
| 3 | pyydetty pos. kontrolli | 0 | 4,471 | 0 | – |
| 4 | testattu | 0 | 4,894 | 1 | 0 / 5 bittiä, 0 / 1 nollasanasolu vahvistettu |
| 5 | testattu | 0 | 4,982 | 0 | 0 / 5 vahvistettu |
| 6 | testattu | 0 | 4,611 | 0 | 0 / 5 vahvistettu |

- **R = 3** ei laukea. Kuten PREREG.md ennakoi, se ei ole positiivinen
  kontrolli tälle tilastolle; putken kontrolli on R = 2.
- **A3.** Kaikki 15 bittiehdokasta jäivät N = 2^26:lla alle rajan 3,403
  (\|z′\| ≤ 1,71). Etumerkki säilyi 9 / 15 ehdokkaalla, mikä vastaa sattumaa.
- **R = 4:n ainoa nollasanasolu** (`m:r1.ab-+.2`, sana w10, 2 osumaa,
  raja 2) antoi N = 2^26:lla 0 osumaa (vahvistusraja 2), joten se ei
  vahvistunut. Testissä A ei siis ole yhtään vahvistettua löydöstä
  R = 4..6:lla.
- **(c) Indeksien yhtäsuuruus** (diagnostiikka), keskiarvo 12 indeksistä,
  joka R:llä 3..6 käytännössä sama:

  | erotyyppi | kierros 1 | kierros 2 | kierros 3 |
  |---|---|---|---|
  | XOR, bitit 0..7 | 0,816 (9,8 / 12 indeksiä Pr = 1) | 0,332 (3,8) | 0,031 (0) |
  | `cd+-`, `cd-+` | 0,921 (11 / 12) | 0,516 (6) | 0,031 (0) |
  | `ab+-`, `ab-+` | 0,837 (10 / 12) | 0,271 (3) | 0,031 (0) |

  `cd±`-erot pitävät 1. kierroksella aktiivisen rivin i1:n ja i2:n
  samoina, kuten pitääkin. i3 muuttuu: δ = 0x80000000 antaa c′ ⊕ M ja siis
  i3:n muutoksen todennäköisyydellä 1. Kolmannella kierroksella jokaisen
  indeksin yhtäsuuruus on 1/32 (satunnaisarvo 0,03125), eli vakiorotaation
  ketju katkeaa viimeistään kolmannella kierroksella.

### 1.2 Testi B: mahdoton differentiaali (sanataso + bitti 0)

408 × 408 syöte–lähtökuviota, jakokohdat t = 1..R−1.

| R | rooli | mahdottomia pareja | luokka / vain pariteetti | jakokohdat |
|--:|---|--:|---|---|
| 3 | mallin kontrolli | 139 002 | 136 166 / 2 836 | t = 1, 2 |
| 4 | mallin kontrolli | 34 216 | 33 226 / 990 | t = 1, 2 |
| **5** | **testattu** | **1 692** | 1 692 / 0 | t = 2 (eteenpäin 2, taaksepäin 3) |
| 6 | testattu | 0 | – | – |
| 7 | testattu | 0 | – | – |

- **Rakenne R = 5:llä.**
  - Lähtöero on yksi sana paikassa 0, 3, 4, 7, 8, 11, 12 tai 15, tyyppiä N,
    E(0x80000000) tai E(1). Kolme käänteiskierrosta pakottaa jonkin
    sanoista 2, 6, 10 tai 14 nollasta poikkeavaksi (N, tai tarkaksi E).
  - 58 syötekuviolla (1 tai 2 aktiivista sanaa) sama sana on kahden
    eteenpäin suunnatun kierroksen jälkeen varmasti nollaero (Z).
  - Kaikki 1 692 ristiriitaa ovat siis muotoa Z / N tai Z / E sanassa
    w2, w6, w10 tai w14. Esimerkki: syöte N[0] ja lähtö N[3], jolloin
    sana w10 on Z eteenpäin ja N taaksepäin.
- **Bitti-0-pariteetti** tuottaa vain R = 3:lla ja 4:llä ristiriitoja, joita
  luokkatasolla ei ole (2 836 ja 990). Syvyydellä 3 eteenpäin suunnatussa
  tilassa ei ole yhtään vakiorelaatiota ja taaksepäin enintään yksi, joten
  pariteetti ei pidennä differentiaaleja R ≥ 5:een.
- **Varmistus (B3)** oikealla V04_Y2:lla:
  - Keskitilat: 1 836 tilaa × 10^6 paria = 1,836 · 10^9 paria, eteenpäin
    oikeilla kierrosvakioilla ja taaksepäin `perm_inv`:llä. **0 poikkeamaa**
    yhdessäkään luokka- tai pariteettiennusteessa.
  - Päästä päähän: R = 3: 408 + 408 miljoonaa paria, R = 4: 408 + 380
    miljoonaa, R = 5: 166 + 24 miljoonaa paria. **0 osumaa** mahdottomiin
    kuvioihin. Kuten PREREG.md toteaa, tällä osalla on vähäinen teho
    (satunnaisosuman todennäköisyys ≈ 2^-448).
- **Mutaatiokontrolli (B4):** 20 / 20 väärennettyä tilaa rikkoutui
  jokaisella 10^6 parilla. Verifioija on siis herkkä virheelliselle
  Z-ennusteelle.

## 2. Jälkikäteiset ajot

Jälkikäteisiä varmistusajoja ei tehty. A3 ja B3 olivat esirekisteröityjä.
Luvun 1.2 rakennekuvaus (mitkä sanat ja kuviot) on laskettu jälkikäteen
samasta spesifikaatiotiedostosta. Se on kuvailua, ei uusi testi.

## 3. Rajoitteet ja poikkeamat

- **Ajurin virhe.** `run_all.sh A` päättyi koodiin 1 R = 4:n nollasanavarmistuksen
  jälkeen, koska rivi `[ -n "$Z" ] && …` palautti 1 kierroksella, jolla ei
  ollut liputettua solua (`set -e`). R = 5:llä ja 6:lla ei ollut liputettuja
  soluja, joten mitään ei jäänyt ajamatta. Rivi korjattiin ajojen jälkeen
  `if`-lauseeksi, ja korjaus on merkitty skriptiin.
- **Testi A** havaitsee vain bittikohtaisia vinoumia (\|corr\| ≳ 1,8 · 10⁻³)
  ja nollasanoja, joiden todennäköisyys on ≳ 2^-22. Se kattaa vain luetellut
  216 eroa; muita modulaarisia eroja tai monibittisiä maskeja ei testattu.
- **Testi B** on konservatiivinen sanatason malli. Kun luokka on A, kaikki
  tieto katoaa, ja jokainen muuttuva rotaatio tuo uuden tuntemattoman.
  "0 ristiriitaa R = 6, 7:llä" tarkoittaa vain, ettei tämä malli
  löydä niitä näillä 408 kuviolla. Se ei tarkoita, ettei 6–7 kierroksen
  mahdottomia differentiaaleja olisi (bittitason tai pidempien kuvioiden
  mallit, MILP/SAT jne.).
- **R = 5:n mahdottomat differentiaalit** ovat lyhennettyjä (truncated)
  rakenteellisia ominaisuuksia 5 / 8 kierroksesta, ilman avainta ja
  permutaatiotasolla. Niitä ei ole kytketty AEAD-moodiin, jossa vain
  rate-osa on syötettävissä ja havaittavissa. Hyökkäystä ei ole esitetty.
  Ne ovat kuitenkin pisin tähän mennessä löydetty deterministinen
  ominaisuus V04_Y2:lle (vrt. rank-vaje R = 3 ja integraali R = 2 aiemmissa
  raporteissa).
- **Kehitysajot ennen committia** on lueteltu PREREG.md:ssä: `model.py
  search 3 4 5` ajettiin kerran ennen committia, mutta R = 4:n ja 5:n
  ristiriitamääriä ei katsottu.
- **Kuorma.** Kone oli samaan aikaan muiden istuntojen käytössä, mikä
  vaikuttaa vain ajoaikoihin.

## 4. Lokit ja SHA-256

Lokit ovat hakemistossa `logs/`. Täydet tarkistussummat ovat tiedostossa
`logs/SHA256SUMS` (`cd cryptanalysis/v04_round56/logs && sha256sum -c SHA256SUMS`).
Keskeiset lokit:

```
5c9ec980659939e32f34123b24ef0d219b39cb8a0af85b409e716106515bfd2e  A_confirm_R4.txt
449c0a453742193bb10f38c23d567f00b9072a77dd650f781317134de4f2364e  A_confirm_R5.txt
9cb62161c4a4d8bbf55c73152b8fee9e7a8554ff42d03d0d5a14f699210daeb2  A_confirm_R6.txt
bb8121810f39abc2d67b7b20676a65173ba810cddecbd20849c88fdf8a3b7996  A_confirmzw_R4.txt
71415c70f8f49e846ac97b0d7e967666a25c69d93f9e2d8af4624a8f1162e7b5  A_scan_R2.txt
4add6d76502c63faec74b1a248316ed8be98f29daed1f7434407e7e5ba1d2c88  A_scan_R3.txt
dc30d1ecab5d94a7242f9ad07039a9f42340e4dada1eca4d6dbcbf18db774e5a  A_scan_R4.txt
688c69df4b92dca214b0397a2dd30ee33f231d7ebdb13565750815f42b37a6ac  A_scan_R5.txt
275c0835f28fbb3deda07950b240186fcc6ddc84022f33d870a452c7899613d6  A_scan_R6.txt
1a3b2903f5b3b59d5f69d626921920cd0ae0f89ad21649b9d4d35bd6802acb29  B_model_search.txt
b231ba89343656a7ea01fc0a98a51e2081b9c1b51420127852f9634e9ede08f1  B_mutation_control.txt
9ef9b4845306a8c1f108bd7a1e9e112d61a03618cae83b8081837399d7943647  B_verify_e2e.txt
4699c40302da28351732837c0af817c98c2663aea0f419c3b9a097d31cd10d3f  B_verify_states.txt
dd6dd08f5407b602d384af786a449062d998a16788c33488a6dc3ef3821a3840  check_ref.txt
a71f3ff748b93ee93a8ff84b275258d354c7e505c8a95815912e2322f70cebc5  model_spec.txt.xz
```

Toisto: `bash cryptanalysis/v04_round56/run_all.sh build && … B && … A && … sums`.
