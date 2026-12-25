# PLAQUE-256 v0.4.0 (V04_Y2): SAT/SMT-bittitason differentiaalianalyysi, raportti

Kohde on lukittu V04_Y2 ja reititys `g2_best`. Säännöt ovat tiedostossa
`PREREG.md`. **Tämä ei ole turvallisuustodiste.** Kaikki tulokset koskevat
avaimetonta permutaatiota.

| | commit |
|---|---|
| Esirekisteröinti ja harnessit | `efd68d554b4f5af988d1d2d61d7be3c0c602411f` |
| Kaikki ajot (`logs/commit_*.txt`) | sama `efd68d5` |
| Tulokset, lokit, jälkikäteinen tarkistus ja tämä raportti | seuraava commit `efd68d5`:n jälkeen haarassa `v0.4-dev` |

**Ratkaisijat** (`logs/versions.txt`):
- Python 3.14.10 omassa venvissä `~/.venvs/plaque-smt`;
- Z3 5.5.0, Bitwuzla 0.11.1, PySAT 1.9.dev27 (CaDiCaL 1.9.5, Kissat 4.0.4);
- gcc 13.3.0.

**Mallien verifiointi ennen hakuja** (`logs/V_models.txt`): V1–V5 olivat
kaikki OK, 0 virhettä.
- Konkreettinen jälki, Bitwuzla-BV-malli ja eksakti bittitason CNF vastaavat
  `ref.permute`:a 100 tilalla × R = 1..4 (q1 ⊕ q2 = 0), ja rivit (r = 0,
  j = 0..3) on tarkistettu indekseineen.
- LM-CNF on tarkistettu kaavaa vastaan (3 000 kolmikkoa), ja kaava on
  tarkistettu tyhjentävästi brute-force-xdp+:aa vastaan sanakoolla 5.
- Ero-CNF:t (`fixed`, `free`, `relaxed`) hyväksyvät oikeat parit, 100 paria
  per R = 1..4.
- D2b:n C-harness: `check_ref.py` OK ja itsetarkistus 1 000 / 1 000.

## 1. Esirekisteröidyt tulokset

### 1.1 D1: eksakti yksi rivi

Taulukossa on pienin löydetty HW(D) + HW(Δ lähtö) eksaktissa CNF:ssä
(CaDiCaL, 120 s / kysely, 1 500 s / työ). Tulos on muotoa
"todistettu alaraja / paras löydetty".

| rivi (r = 0) | `fixed` (i1, i2, i3 samat) | `any` (ei indeksiehtoa, kontrolli) |
|--:|---|---|
| j = 0 | ≥ 1 / **4** (sisään 2, ulos 2) | ≥ 1 / 8 |
| j = 1 | ≥ 1 / 7 | ≥ 1 / 34 |
| j = 2 | **≥ 2** / 21 | ≥ 1 / 10 |
| j = 3 | ≥ 1 / 9 | ≥ 1 / 9 |

- **Kaikki todistajat on verifioitu `ref.permute`:lla** (R = 1, sama lähtöero),
  ja `fixed`-pareissa indeksien yhtäsuuruus on laskettu uudelleen.
  - Rivin 0 paras pari: D = (0, 0, 0x00010000, 0x00010000), eli bitti 16
    sanoissa c ja d. Lähtö: Δb′ = 0x100 ja Δd′ = 0x10000. Indeksit pysyvät
    samoina.
  - Tällä painolla löytyi myös MSB-versio: D = (0, 0, M, M) → Δb′ = 0x80 ja
    Δd′ = M.
  - Rakenne: Δ(d + c) = 0 pitää i1:n ja a′:n samoina, Δd siirtyy b′:hon yhtenä
    bittinä, ja c′ = c + rev(b′) + a′ kumoaa eron.
- **Eksaktia minimiä ei saatu yhdellekään riville.** Nouseva UNSAT-todistus
  aikakatkaistiin jo kohdassa w ≤ 1 (paitsi rivillä 2: w ≤ 1 UNSAT 33 s:ssa),
  vaikka bijektiivisyydestä seuraa triviaalisti w ≥ 2. Siksi Z3- ja
  Bitwuzla-ristiintarkistuksia (vain eksaktille minimille) ei ajettu.
- **Kontrolli min_any ≤ min_fixed** pätee mallin ominaisuutena, mutta
  löydetyt arvot eivät täytä sitä riveillä 0–2. Syy on haun keskeneräisyys
  (TIMEOUTit `any`-bisektiossa), eivät tulokset sinänsä.

### 1.2 D2a: Lipmaa–Moriai-polut, koko 512-bittinen permutaatio

| R | `free` (rotaatiomäärät vapaat, kustannus 0) | `fixed` (viitetilan rotaatiot) |
|--:|---|---|
| 1 | **0** (eksakti) | **0** (eksakti) |
| 2 | **0** (eksakti) | **7** (eksakti; CaDiCaL UNSAT w ≤ 6, Kissat vahvisti UNSAT 24 s) |
| 3 | **0** (eksakti) | todistettu ≥ 12, paras löydetty 22 |
| 4 | **0** (eksakti) | todistettu ≥ 12, paras löydetty 52 |
| 5 | **0** (eksakti) | todistettu ≥ 22, ei polkua (yläraja w ≤ 160 → TIMEOUT 300 s) |

- **`free`:** painon 0 polku on olemassa jokaiselle R = 1..5. Erot ovat vain
  sanojen MSB:ssä, esimerkiksi R = 2: M sanoissa b ja c jokaisella rivillä,
  jolloin Δ(d + c) = M. Modulaarinen summa ei maksa MSB:ssä mitään, ja
  ratkaisija valitsee rotaatiot niin, että erot pysyvät MSB:ssä.
  **Ilmaisen vakiorotaation malli ei siis anna mitään alarajaa.** Kaikki
  LM-tason suoja tulee rotaatioiden datariippuvuudesta.
- **`fixed`:** R = 2:n minimi on 7. R ≥ 3:lle todistettiin vain alarajat
  12, 12 ja 22. Ne ovat UNSAT-todistuksia aikarajojen sisällä, eivät
  minimejä.

### 1.3 D2b: polut oikealla V04_Y2:lla (N = 2^24)

| polku | LM-paino | oikea V04_Y2 | kiinteärotaatioversio (kontrolli) | kaikki indeksit samat |
|---|--:|--:|--:|--:|
| R = 2 `fixed` | 7 | 0 | 525 181 (2^-5,00) | 0 |
| R = 2 `free` | 0 | 0 | 2^24 (p = 1) | 0 |
| R = 3 `fixed` | 22 | 0 | 0 | 0 |
| R = 3 `free` | 0 | 0 | 2^24 (p = 1) | 0 |
| R = 4 `fixed` | 52 | 0 | 0 | 0 |
| R = 4 `free` | 0 | 0 | 2^24 (p = 1) | 0 |

- **Ei liputusta:** oikealla V04_Y2:lla kertyi 0 osumaa kaikilla poluilla,
  myös R = 2:lla. Kontrolli toimii: kiinteärotaatioversiossa R = 2 `fixed`
  saa p = 2^-5,00 ≥ 2^-7, ja `free`-polut toteutuvat todennäköisyydellä 1.
  Mallivaroitusta ei tule, koska sääntö koskee vain polkuja, joiden w ≤ 16.
  R = 3 `fixed` (w = 22) antoi kontrollissa 0 osumaa, kun odotus oli noin 4.
  Tämä on mahdollista, koska polun todennäköisyys ei ole yhtä kuin
  differentiaalin, mutta se kirjataan.
- **Indeksit eivät koskaan pysyneet kaikki samoina** yhdessäkään
  2^24 parista, ei edes R = 2:lla. Mekanismi: MSB-ero indeksin lähteessä
  vaihtaa indeksin ylimmän bitin aina, koska (x ⊕ M)·PHI = x·PHI + M
  (mod 2^32), kun PHI on pariton. Datariippuva rotaatio siis katkaisee juuri
  ne polut, jotka ovat LM-mielessä ilmaisia.

### 1.4 D3: bittitason mahdottomat differentiaalit (1 bitti → 1 bitti)

- **R = 3:lla ei ollut kohteita** (PREREG-poikkeama). Sanatason malli kattaa
  jo kaikki 1 024 M/L → M/L -yhden sanan paria (ja M/L → N).
- **`relaxed`-SAT** (luotettava relaksaatio, CaDiCaL, 60 s; UNSAT vahvistettu
  Kissatilla):

| joukko | SAT | UNSAT | TIMEOUT |
|---|--:|--:|--:|
| **R = 4, 16 kohdetta** (sanatasolla ei ristiriitaa) | 6 | **10** (kaikki Kissatin vahvistamia) | 0 |
| R = 5, 8 kohdetta (laajennus) | 8 | 0 | 0 |
| positiivinen kontrolli (sanatason ID:t R = 3, 4, 5, 5) | 0 | 4 | 0 |
| negatiivinen kontrolli (oikeat R = 3 -parit) | 2 | 0 | 0 |

R = 4:n UNSAT-kohteet:
`L[w0]→M[w2]`, `L[w3]→M[w3]`, `M[w2]→L[w3]`, `M[w7]→L[w13]`,
`M[w4]→L[w13]`, `L[w8]→L[w13]`, `L[w11]→M[w1]`, `M[w8]→L[w11]`,
`L[w12]→M[w15]` ja `M[w15]→L[w9]`.

- Esirekisteröidyn säännön mukaan nämä **10 ovat uusia bittitason
  mahdottomia differentiaaleja R = 4:lle**, joita sanatason malli ei
  löytänyt. Ne pätevät jokaisella vakiolla ja rotaatiolla, koska malli on
  luotettava relaksaatio. Siihen nojaavat kolme seikkaa: LM-ehto on
  välttämätön jokaiselle todelliselle siirtymälle, myös vakion summalle;
  muuttuvan indeksin lähtö on rajoittamaton; ja V4b on tarkistettu.
- R = 5:llä bittitaso ei lisännyt mitään (8 / 8 SAT).
- **Eksakti Bitwuzla** (60 s) antoi 30 / 30 TIMEOUT, myös kontrolleille.
  Eksakti kahden kopion 3–5 kierroksen malli ei ratkea tällä aikarajalla
  kumpaankaan suuntaan.

## 2. Jälkikäteinen tarkistus (ei esirekisteröity)

`posthoc_d3_soundness.py` ja `logs/posthoc_D3_soundness.txt`: jokaiselle
D3-kohteen syöte-erolle 1 000 oikeaa V04_Y2-paria (R = 4: 15 syöte-eroa,
R = 5: 8). Täysi välierojälki annettiin `relaxed`-CNF:lle. **23 000 / 23 000
hyväksyttiin**, eli malli ei hylännyt yhtään oikeaa paria juuri näillä
syötteillä. Tämä tukee luotettavuutta, mutta ei todista sitä.
1 bitti → 1 bitti -tapahtuman todennäköisyys on satunnaisesti noin
2^-511, joten UNSAT-väitteitä ei voi varmistaa empiirisesti suoraan.

## 3. Rajoitteet

- **LM-oletukset.**
  - Vakion k summat mallinnetaan satunnaisavaimena (Markov-oletus).
  - D2a:n `fixed` käyttää yhtä viitetilan rotaatiotaulukkoa. Muut taulukot
    antavat muita painoja.
  - Polun paino ei ole differentiaalin todennäköisyys (klusterointi
    puuttuu).
  - Indeksien yhtäsuuruuden hinta on 0, joten D2a:n luvut eivät ole V04_Y2:n
    alarajoja.
- **Alarajat** ovat aikarajojen sisällä todistettuja (R ≥ 3 `fixed` ja kaikki
  D1:n rivit). Pidempi aika tai parempi koodaus voi nostaa niitä.
  D1:n "paras löydetty" on yläraja minimille.
- **D3** testasi 24 kohdetta 304 + 784:stä. UNSAT-tulokset ovat
  rakenteellisia avaimettoman permutaation ominaisuuksia 4 / 8 kierroksesta,
  eikä niitä ole kytketty AEAD:hen. Ne eivät ole pidempiä kuin sanatason
  R = 5 -tulokset, vaan kattavat eri pareja. R = 5:llä bittitaso ei löytänyt
  uutta.
- **Eksakti BV-SMT** ei ratkennut 60 s:ssa yhdelläkään D3-kyselyllä, ja D1:ssä
  Bitwuzla oli kehitysajossa liian hidas. Eksaktit tulokset ovat siksi vain
  CNF-pohjaisia (`BB`, verifioitu V2b:llä).
- **Ajoaika:** D1 + D2a noin 33 min (pisin työ, R = 5 `fixed`, 1 956 s;
  viimeinen kysely ylitti työrajan aikarajansa verran), D3 4 min ja D2b 5 s.
  Kone oli samaan aikaan muiden istuntojen käytössä.

## 4. Lokit ja SHA-256

`logs/SHA256SUMS` (`cd cryptanalysis/v04_smt_bit/logs && sha256sum -c SHA256SUMS`).
Keskeiset:

```
f4b94a1ecc255ca3ad9bb3293d247f70eb4da95beec7f34ea810ffa4b0a2fc47  V_models.txt
c8ce0a14e173d6b9a396d45ee20fb2478b20c79b28bae5b3da2a2ea28db08558  D1_row0_fixed.txt
52f4dea2314edd5ca3237d666464a0b008d435d9f6ea5c58a0c43c8410f3826e  D2_trail_R2_fixed.txt
7088c9ad4454ef74af49aee4583774e452640ab51fdbf1fa75e5fbdb3d95f0e9  D2_trail_R2_free.txt
9e41fccd5ee84fd0b642eef081f7623f67a9bdf3f91ec4b7ba77b83ebe6bba46  D2_trail_R3_fixed.txt
727a81cd7ba23b1e274c341e95faa688586ba8a0827ec43b88a8e8ec8beda17c  D2_trail_R4_fixed.txt
cb6874062bf5746a29bdafbf1b3ef04d1309cb358f34bbe97d63c6cdb5ce3f21  D2_trail_R5_fixed.txt
0c9f83e7215363220baa781ad891b8155d8c6718b975b749d500a751bfbb9449  D2b_measure.txt
43e47f23365106281bee00080fa0860b157d7fd63c8eb4c28d81c8522580593c  D3_relaxed.txt
bb0150e4fbe45881311000647886630b5bc8fb43f6a745515531584af6c6fd73  D3_exact.txt
7b58961ef68340e4158ae44d5ceb16c88ff5930f7f2da33056f43c02a2084c6e  posthoc_D3_soundness.txt
```

Toisto: `bash cryptanalysis/v04_smt_bit/run_all.sh verify && … D1D2 && … D3 && … D2b && … sums`.
Python on venvissä, jossa ovat `z3-solver`, `python-sat` ja `bitwuzla`
(`PY=…`). D1:n ja D2a:n aikarajatulokset riippuvat koneen kuormasta.
