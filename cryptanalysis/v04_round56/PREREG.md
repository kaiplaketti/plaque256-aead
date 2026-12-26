# PLAQUE-256 v0.4.0 (V04_Y2): kierros 5–6, esirekisteröinti

Tämä esirekisteröinti koskee lukittua v0.4.0-permutaatiota (V04_Y2,
`ref/plaque256_ref.py`, SPEC.md luku 2, reititys `g2_best` = `ORDER`).
Koodi on tässä hakemistossa. Tiedostoihin `src/`, `paper/`,
`CRYPTANALYSIS.md` ja `README.md` ei kosketa. Tämä tiedosto ja harnessit
committoidaan ennen täysimittaisia ajoja. Tuloksia tulkitaan vain näillä
säännöillä; kaikki muu merkitään raportissa (`REPORT.md`) jälkikäteiseksi.
Tulokset eivät ole turvallisuustodiste.

## 0. Yhteiset määritelmät

- **Siemen** `0x20261224`. Jokainen satunnainen sana on
  `mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN)` (laskuripohjainen
  SplitMix64). Laskurit summataan, joten tulos ei riipu säiemäärästä.
  Virtatunnisteet on kirjattu harnessien otsakekommentteihin.
- **R-kierroksen permutaatio** on `ref.permute(block, R)` (kierrokset
  r = R−1 .. 0). `perm_inv` kääntää kierrokset r = 0 .. R−1.
- **Yhtäpitävyys ennen ajoja** (`check_ref.py`, `logs/check_ref.txt`): kun
  R = 1..12, kustakin binääristä tarkistetaan:
  - 4 permutaatiovektoria `ref.permute`:a vastaan;
  - 4 käänteisvektoria: binäärin x′ = perm_inv(y) täyttää
    ref.permute(x′, R) ⊕ y = 0;
  - 3 072 edestakaista muunnosta perm_inv(perm(x)) ⊕ x = 0.

  Molemmat binäärit: OK, 0 virhettä. Lisäksi `rotdiff` vertaa
  instrumentoitua permutaatiota (`perm_idx`) `perm`:iin 768 lohkolla
  jokaisen ajon alussa.
- **Build:** gcc 13.3.0, `-O3 -march=native -fopenmp`,
  `OMP_NUM_THREADS=14`, `nice -n 10`. Ajuri on `run_all.sh build | A | B | sums`.
- **Bonferroni:** α = 0,01 perhettä kohden. z = (2c − N)/√N; kaksisuuntainen
  kynnys z, jolla m · erfc(z/√2) = 0,01. Harvinaisten tapahtumien kynnys on
  pienin k, jolla m · P(Poisson(λ) ≥ k) ≤ 0,01.

## A. Vakiorotaatiodifferentiaalit (`rotdiff.c`)

**Hypoteesi H_A.** RC5/RC6-tyyppiset erot, jotka pitävät ensimmäisen
kierroksen rotaatioindeksit samoina, antavat R ≥ 4:llä havaittavan
bittivinouman tai nollasanan. Nollahypoteesi: lähtöero on satunnainen.

**A1, syöte-erot (216):**
- 0..127: XOR-ero, yksi bitti b = 0..7 jokaisessa 16 sanassa.
- 128..215: modulaariset kahden sanan erot rivillä j = 0..3, kun
  δ ∈ {1, 2, 4, 8, 16, 0x80000000}:
  - `cd+-` (c + δ, d − δ) ja `cd-+` (c − δ, d + δ): d + c ei muutu, joten
    a′ sekä 1. kierroksen indeksit i1 = ((d+c+rc)·PHI)>>27 ja i2 = i(a′)
    ovat samat;
  - `ab+-` (a + δ, b − δ) ja `ab-+` (a − δ, b + δ): d + c ei muutu, joten
    i1 on sama.

  Kun δ = 0x80000000, +δ = −δ, joten vain `cd+-` ja `ab+-` säilyvät.
  Yhteensä 4 · (5 · 4 + 2) = 88 ≤ 96.

**A2, mittaus:** R = 2 (putkikontrolli), R = 3 (pyydetty positiivinen
kontrolli), R = 4, 5, 6 (testatut). N = 2^23 paria / ero.
- (a) Lähtöeron 512 bittiä. Perhe kierrosta kohden 216 · 512 = 110 592;
  liputus, jos \|z\| > **5,345**.
- (b) Δw = 0 jokaiselle 16 sanalle. Perhe kierrosta kohden 216 · 16 = 3 456,
  λ = 2^-9; liputus, jos lukumäärä ≥ **2**.
- (c) Diagnostiikka, ei kynnystä: Pr[indeksi sama] ensimmäisen kolmen
  suoritetun kierroksen 12 rotaatioindeksille (4 riviä × i1, i2, i3).
  Raportoidaan keskiarvo, pienin ja suurin arvo sekä niiden indeksien
  määrä, joille Pr = 1 (satunnaisodotus 1/32).

**A3, varmistus:** kunkin R = 4, 5, 6:n top-5 \|z\| -ehdokasta
(yhteensä 15) ajetaan uudelleen riippumattomalla virralla, N = 2^26.
Ehdokas on vahvistettu, jos etumerkki on sama ja \|z′\| > **3,403**
(Bonferroni 15). Jos jokin nollasanasolu liputtuu R = 4..6:lla (m solua
yhteensä), solut ajetaan uudelleen N = 2^26:lla, ja solu on vahvistettu,
jos lukumäärä ≥ poisson_k(m, 2^-6).

**Tulkinta.** Löydös on vain vahvistettu ehdokas. Liputus, joka ei
vahvistu, raportoidaan vääränä hälytyksenä.

**Kontrollin odotus.** R = 2:lla esiintyy liputuksia. R = 3 on pyydetty
positiiviseksi kontrolliksi, mutta aiemmat ajot (V04_EXTRA_AUDIT 1.2,
V04_DEEP_AUDIT 1.2) eivät nähneet R = 3:lla yksittäisbittien vinoumaa. Siksi
R = 3:n tulos raportoidaan sellaisenaan: jos se ei laukea, R = 3 ei ole
positiivinen kontrolli tälle tilastolle, ja putken kontrolli on R = 2.

## B. Mahdoton differentiaali, sanataso + bitti-0 (`model.py`, `idverify.c`)

**Hypoteesi H_B.** Lukitulla V04_Y2-rivillä ja `g2_best`-reitityksellä on
5–7 kierroksen mahdottomia differentiaaleja, jotka deterministinen
miss-in-the-middle-malli löytää 1- ja 2-sanaisilla syöte- ja lähtöeroilla.

**B1, malli** (säännöt `model.py`:n otsakkeessa):
- Jokaisen sanan XOR-erolla on luokka Z (0), E (tarkka arvo), N (nollasta
  poikkeava) tai A (mikä tahansa). Lisäksi bitti 0 esitetään affiinina
  GF(2)-lausekkeena tuntemattomista.
- Bitti 0 on tarkka yhteen- ja vähennyslaskussa sekä XOR:issa. Tuntematon
  syntyy, kun rotaation argumentti tai indeksi voi muuttua, ja rev32:sta,
  jos sana ei ole tarkka (rev32(x)[0] = x[24]). Siksi
  c′[0] = c[0] ⊕ b′[24] ⊕ a′[0] on mukana: Δb′[24] on tuntematon, ellei b′
  ole tarkka.
- Malli ei käytä kierrosvakioita, joten t kierroksen eteenpäin suunnattu tila
  on sama kaikilla R.

**B2, haku:**
- Kuvioita on 408 kummallakin puolella: 1 tai 2 aktiivista sanaa, ja kaikki
  aktiiviset sanat ovat samaa tyyppiä N, E(0x80000000) tai E(0x00000001).
- R = 5, 6, 7 ovat testattuja ja R = 3, 4 mallin positiivisia kontrolleja.
  Jakokohdat ovat t = 1..R−1, eli eteenpäin t ja taaksepäin R − t kierrosta.
- Pari (p, q) on mahdoton, jos jollakin t:llä keskitilat ovat ristiriidassa:
  - luokkaristiriita: Z vastaan E/N, tai E(v) vastaan E(w), v ≠ w;
  - pariteettiristiriita: yhtälöryhmällä F_i[0] = B_i[0] ei ole ratkaisua.

  Kaikki ristiriidat raportoidaan R:n, tyypin ja jakokohdan mukaan.

**B3, empiirinen varmistus** (jokaiselle löydetylle ristiriidalle, kun
todistava jakokohta on ensimmäinen löydetty t):
- **Keskitilat:** jokaisesta ristiriidan käyttämästä eteenpäin suunnatusta
  tilasta ajetaan 10^6 paria oikealla V04_Y2:lla (kierrokset r = R−1 ..
  R−t). Jokaisesta taaksepäin suunnatusta tilasta ajetaan 10^6 paria
  `perm_inv`:llä (kierrokset 0 .. R−t−1). Jokainen luokkaennuste ja
  pariteettirelaatio tarkistetaan.
- **Päästä päähän:** jokaisesta (R, p):stä 10^6 paria täyden R-kierroksen
  permutaation läpi, ja jokaisesta (R, q):sta 10^6 paria `perm_inv`:n läpi.
  Lasketaan osumat mahdottomiin kuvioihin.

  Huom.: tämä on vaadittu tarkistus, mutta sen teho on vähäinen, koska
  satunnaisparin osuma 1–2 sanan kuvioon on luokkaa 2^-448.
- **Hyväksymissääntö:** 0 poikkeamaa sekä keskitiloissa että päästä päähän.
  Jos jokin tila rikkoutuu, malli on sille tilalle virheellinen, ja kaikki
  siihen nojaavat ristiriidat raportoidaan peruttuina.

**B4, mutaatiokontrolli:** spesifikaation 20 ensimmäisessä tilassa
ensimmäinen Z muutetaan N:ksi (`mutate_spec.py`). Verifioijan on
raportoitava poikkeamat kaikissa 20:ssä tilassa; muuten verifioija ei ole
herkkä.

## Kehitysajot ennen committia (avoimuus)

- `rotdiff scan 3 14` (2^14 paria, 0 liputusta) ja `rotdiff scan 2 12`
  (putkikontrolli, liputuksia).
- `model.py search 3 4 5` ajettiin kerran. R = 3:n tulos tarkasteltiin:
  139 002 / 166 464 ristiriitaa. R = 4:n ja 5:n IDs-lukuja ei katsottu, mutta
  syvyysyhteenveto näkyi: eteenpäin syvyydellä 3 ei ole Z-sanoja eikä
  relaatioita, ja taaksepäin syvyydellä 3 on enintään 1 relaatio. Malli on
  deterministinen, joten virallinen ajo toistaa sen.
- `idverify states/e2e` R = 3 -spesifikaatiolla: 0 poikkeamaa
  1 072 tilassa ja 0 osumaa 816 · 10^6 parissa. Mutaatiokontrolli: 20 / 20
  tilaa rikkoutui.

Savutestien jälkeen sääntöihin ei tehty muutoksia. Lisäyksiä tehtiin
kolme: R = 2 -putkikontrolli testiin A, R-kenttä eteenpäin suunnattujen
tilojen riveille (kierrosvakiot) ja mutaatiokontrolli.
