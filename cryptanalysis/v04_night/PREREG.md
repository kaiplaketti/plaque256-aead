# PLAQUE-256 v0.4.0 (V04_Y2): yöpatteri `v04_night` – esirekisteröinti

Päivämäärä 2026-12-26. Tämä tiedosto, harnessit ja `run_all.sh` committoidaan
ennen täysimittaisia ajoja. Tulokset kirjataan erilliseen `REPORT.md`:hen.
Testit ovat tilastollisia testejä annetuilla otoskooilla, eivät
turvallisuustodiste. Vakioita, kynnyksiä, siemeniä tai otoskokoja ei muuteta
tulosten perusteella; muutos kirjataan erikseen päivämäärällä ja syyllä.

## 0. Yhteiset määritelmät

- Permutaatio: `common.h` (rivit kopioitu sellaisenaan tiedostosta
  `cryptanalysis/v040_overnight.c`, commit `08c5d29`), `perm_fwd(s, R)` ja
  `perm_inv(s, R)`; R-kierroksinen versio on sama kuin v040_overnightissa.
- Itsetestit (`run_all.sh build`): `perm_fwd` = REF4 / REF5 / REF8
  (`ref/plaque256_ref.py`); `perm_inv(perm_fwd(s,R),R) = s`, R = 1..12,
  120 000 tilaa; GPU-ytimen `perm_fwd` = REF4/5/8.
- Virran `fwd` 1 MiB etuliite on tavu tavulta sama kuin
  `v04_redteam stream V04_Y2 R` (R = 4, 5), jolla CRYPTANALYSIS.md 9.3 ajettiin.

## 1. Testi 1: PractRand (PractRand 0.96, `RNG_test stdin64 -tlmin 256MB`)

Virrat (`stream.c`), syötetila i: `w[k] = 0x9e3779b9·(k+1) + 0x1234567`,
`w0 || w1 = i` (64-bittinen laskuri), kuten 9.3:ssa:

| Virta | R | -tlmax | Ajo |
|---|---|---|---|
| `fwd` (P) | 4 | 256 GB | J1 |
| `fwd` | 5 | 128 GB | J3 |
| `fwd` (kontrolli) | 3 | 16 GB | J2 |
| `inv` (P^-1, samat syötteet) | 3 | 16 GB | J2 |
| `inv` | 4 | 64 GB | J2 |
| `inv` | 5 | 64 GB | J2 |
| `inv` | 6 | 64 GB | J2 (lisätty savutestin jälkeen, ks. 4) |
| `aead`: seal, 8 kierrosta, 1 024 nollatavua, tyhjä AD, nonce = 96-bittinen LE-viestilaskuri, avain = 32 tavua SplitMix64(`0x7630346e00000001`), tuloste ct ‖ tag | 8 | 64 GB | J3 |

Sääntö: raportoidaan jokaisen pituuden PractRand-luokitukset sellaisinaan.
Virta "epäonnistuu" pituudella L, jos PractRand merkitsee jonkin tuloksen
"FAIL" (millä tahansa FAIL-tasolla). "unusual", "suspicious" ja "very
suspicious" raportoidaan sellaisinaan, eikä niitä lueta epäonnistumisiksi.

## 2. Testi 2: rotaatiotesti (`rot.c`, CPU)

x tasainen (SplitMix64, siemen `0x7630346e00000002`), t ∈ {1, 2, 4, 8, 16, 31},
`y = ROTL_t(x)` sanoittain, `D = P_R(y) ⊕ ROTL_t(P_R(x))`. Kullekin 512
bitille `z = (2·n0 − N)/√N`, n0 = nollabittien määrä. N = 2^32, R = 0..6
(R = 0 positiivinen kontrolli). R liputetaan, jos jokin 3 072 solusta
(512 × 6) ylittää |z| > 4.654 (kaksisuuntainen Bonferroni, α = 0.01).
Lisäksi raportoidaan nollasanojen määrä (nollaodotus 16·N·2^-32 = 16).

## 3. Testi 3: yksittäisbittien lineaariskannaus GPU:lla (`gpu_lin.py`)

x tasainen (SplitMix64, avain siemenestä `0x7630346e00000003` ja R:stä),
y = P_R(x). Kaikki 512 × 512 paria (syötebitti u, lähtöbitti v):
`corr = (1/N) Σ (−1)^(x_u ⊕ y_v)`, `z = corr·√N`, laskettuna matriisitulona
(float32-erät 2^19 riviä, tarkka; summat float64). R liputetaan, jos
max |z| > 5.499 (kaksisuuntainen Bonferroni, 262 144 solua, α = 0.01).
Otoskoot: R = 0 (kontrolli) 2^20; R = 1, 2, 3: N = 2^32; R = 4, 5: N = 2^34.
Kunkin R:n 5 suurinta |z|-solua mitataan uudelleen tuoreella avaimella
(siemen `0x7630346e00000004`) samalla N:llä; tuoreet z-arvot raportoidaan
ilman lisäsääntöä. Vertailu: V04_EXTRA_AUDIT 2 (N = 2^24, sama maskijoukon
yksittäisbittiosa).

## 4. Savutestit ennen lukitusta

- `stream selftest`, `rot 16 3`, `rot 24 6`, `gpu_lin.py 24 0 1 4` ja
  `gpu_lin.py 24 4`: itsetestit PASS; `conf`-ydin toistaa täyden skannauksen
  z-arvot (N = 2^22, R = 3, 5 solua) tarkasti.
- Virrat `fwd` R = 4, 5 (1 MiB) = `v04_redteam stream`.
- **Savutestissä havaittu poikkeama (ennen lukitusta):** `inv` R = 4,
  2 GiB: `mod3n(5):(2,9-0) R = +14.5, p = 4.5e-8, very suspicious`
  (`logs/smoke_inv_r4_2g.txt`; 256 MiB – 1 GiB ei poikkeamia). Rivit
  `inv` R = 3, 4, 5 oli päätetty ennen tätä; rivi `inv` R = 6 lisättiin tämän
  havainnon jälkeen. Virta on deterministinen (ei siementä).

## 5. Ajot

`run_all.sh build`, sitten rinnakkain J1–J5 (lokit `logs/`, eivät gitissä).
Arvioitu kesto noin 4 h. Muisti: koneella on käynnissä ulkopuolinen
`bfs`-prosessi (~8,7 GB RSS), jota tämä ajo ei sammuta; RNG_test käyttää
~0,3 GB / ajo.
