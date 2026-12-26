# PLAQUE-256 v0.4.0 (V04_Y2): yöpatteri `v04_night` – tulokset

Esirekisteröinti: `PREREG.md` (commit `c307c34`, ennen täysimittaisia ajoja).
Ajot 2026-12-26 01:08–05:44 UTC, `run_all.sh J1..J5` rinnakkain, kone:
16 säiettä, RTX 3060 Laptop (6 GB). Tulokset ovat tilastollisia testejä
annetuilla otoskooilla ja virroilla; **ne eivät ole turvallisuustodiste**.

## 0. Virheet ja rajoitteet (ensin)

- **Lokit eivät ole gitissä** (`.gitignore`: `cryptanalysis/v04_night/logs/`).
  Jokainen luku alla on lokista `cryptanalysis/v04_night/logs/<nimi>.txt`;
  sha256-etuliitteet kohdassa 4.
- **`inv` R = 6 lisättiin savutestin jälkeen.** `inv` R = 4 antoi savutestissä
  (2 GiB) "very suspicious" -tuloksen ennen lukitusta (PREREG 4). Rivit
  `inv` R = 3, 4, 5 ja kaikki muut testit oli päätetty ennen sitä.
- **PractRand-syötteet ovat rakenteellisia:** laskuri sanoissa w0, w1 ja
  14 vakiosanaa (sama kuin CRYPTANALYSIS.md 9.3). Tulos koskee tätä
  syöteperhettä, ei tasaisia syötteitä.
- **Käänteispermutaatiota P^-1 ei käytetä AEAD-moodissa.** `inv`-tulokset
  ovat avaimettoman permutaation ominaisuuksia, eivät hyökkäyksiä
  AEAD:hen.
- **PractRand lopettaa ensimmäiseen FAIL-tulokseen** (generaattori päättyy
  SIGPIPE 141, RNG_test 0). FAIL-virroille ei siis ole tuloksia
  suuremmilla pituuksilla.
- **Rotaatiotesti** käyttää samaa t:tä kaikille sanoille eikä kompensoi
  vakioita rc ja k (puhdas rotaatiopari, ei RX-ero).
- **Lineaariskannaus** kattaa vain yksittäisbittimaskit (512 × 512);
  monibittimaskeja ei testattu.
- **Ajojen aikana** koneella oli tämän session aiemmin käynnistämä ja orvoksi
  jäänyt `find`/`bfs`-prosessi (~8,7 GB), joka pysäytettiin klo ~01:15 UTC.
  Mikään ajo ei kaatunut; vaikutus ajoaikoihin on mittaamatta.

## 1. Testi 1: PractRand (AJETTU)

`./stream MODE R BYTES | RNG_test stdin64 -tlmin 256MB -tlmax L`
(`stream.c` sha256 `1d054351…`).

| Virta | R | -tlmax | Tulos | Testejä viimeisellä pituudella | Loki |
|---|---|---|---|---|---|
| `fwd` P | 3 (kontrolli) | 16 GB | **FAIL 2 GiB**: `BRank(12):score:3584 R = +17.8, p ≈ 2.3e-13`; "unusual" 256 MiB (Gap-16:B p = 9.3e-4) ja 1 GiB (BRank p ≈ 3.2e-4) | 242 | `pr_fwd_r3_16g.txt` |
| `fwd` P | **4** | 256 GB | **ei poikkeamia millään pituudella 256 MiB – 256 GiB** | 332 | `pr_fwd_r4_256g.txt` |
| `fwd` P | **5** | 128 GB | **ei poikkeamia 256 MiB – 128 GiB** | 320 | `pr_fwd_r5_128g.txt` |
| `inv` P^-1 | 3 (kontrolli) | 16 GB | **FAIL 256 MiB**: 112 FAIL-riviä (BCFN ym., pienin p ≈ 8e-8579) | 185 | `pr_inv_r3_16g.txt` |
| `inv` P^-1 | **4** | 64 GB | **FAIL 4 GiB**: `mod3n(5):(2,9-0) R = +29.0, p = 6.2e-16`; sama testi 2 GiB: R = +14.5, p = 4.5e-8 "very suspicious"; 256 MiB – 1 GiB ei poikkeamia | 256 | `pr_inv_r4_64g.txt` |
| `inv` P^-1 | **5** | 64 GB | ei FAIL-tuloksia 64 GiB:iin; yksi "unusual" 2 GiB (`BCFN(2+3,13-1U)` p = 1.6e-4) | 308 | `pr_inv_r5_64g.txt` |
| `inv` P^-1 | 6 | 64 GB | ei FAIL-tuloksia 64 GiB:iin; yksi "unusual" 512 MiB (`[Low16/64]DC6-9x1Bytes-1` p = 1−9.5e-4) | 308 | `pr_inv_r6_64g.txt` |
| `aead` seal, 8 kierrosta | 8 | 64 GB | **ei poikkeamia 256 MiB – 64 GiB** | 308 | `pr_aead_r8_64g.txt` |

Ajoajat (RNG_test): `fwd` R4 256 GiB 5 619 s, `fwd` R5 128 GiB 2 853 s,
`inv` R5 64 GiB 1 647 s, `inv` R6 64 GiB 1 633 s, `aead` 64 GiB 2 147 s.

Lukema: eteenpäin suunnassa PractRand erottaa R = 3:n (2 GiB) mutta ei R = 4:ää
256 GiB:iin asti; käänteissuunnassa raja on yhtä kierrosta myöhemmin:
R = 4 erottuu (4 GiB), R = 5 ja R = 6 eivät 64 GiB:iin. Tämä on
yhdenmukainen V04_INV_ZEROSUM_REBOUND.md:n havainnon kanssa (P^-1:n SAC
sulkeutuu R = 4:llä, P:n R = 3:lla). Se on julkaisematon työtiedosto, joka
ei ole repossa eikä osa mitään committoitua raporttia; committoidut
käänteissuunnan tulokset ovat CRYPTANALYSIS.md 9.5:ssä. Syy-yhteyttä ei ole
testattu.

## 2. Testi 2: rotaatiotesti (AJETTU)

`OMP_NUM_THREADS=10 ./rot 32 6` (`rot.c` sha256 `bdea96e6…`), siemen
`0x7630346e00000002`, N = 2^32 / (R, t), kynnys |z| > 4.654 (3 072 solua / R).

| R | liputettuja / 3 072 | max \|z\| | nollasanoja (6 t:tä yht., nollaodotus 96) | aika |
|---|---|---|---|---|
| 0 (kontrolli) | 3 072 | 65 536 | — (kaikki) | 540 s |
| 1 | 844 | 1 282.3 | 25 214 | 637 s |
| **2** | **0** | 4.099 | 87 | 746 s |
| **3** | **0** | 3.978 | 96 | 869 s |
| **4** | **0** | 3.525 | 102 | 982 s |
| **5** | **0** | 3.917 | 89 | 1 044 s |
| **6** | **0** | 4.137 | 102 | 1 100 s |

Loki `rot_n32.txt` (t-kohtaiset rivit). Rotaatiorelaatio ei näy tällä
otoksella R ≥ 2.

## 3. Testi 3: yksittäisbittien lineaariskannaus GPU:lla (AJETTU)

`gpu_lin.py` (sha256 `a429618e…`), kynnys |z| > 5.499 (262 144 solua / R).
Havaittava |corr| kynnyksellä: 2^32: 8.4e-5, 2^34: 4.2e-5
(V04_EXTRA_AUDIT 2, N = 2^24: 1.3e-3).

| R | N | liputettuja | max \|z\| | keskim. z² | 5 suurinta \|z\| → tuore z (siemen `…04`) | aika |
|---|---|---|---|---|---|---|
| 0 (kontrolli) | 2^20 | 512 (diagonaali) | 1 024 | 2 049.0 | — | 1 s |
| 1 | 2^32 | 0 | 4.526 | 0.9969 | 4.53→+0.08, 4.39→+1.06, 4.38→−1.81, 4.29→+1.86, 4.20→−1.24 | 1 490 s |
| 2 | 2^32 | 0 | 5.061 | 0.9996 | 5.06→−0.44, 4.60→+0.11, 4.52→+0.23, 4.24→−1.86, 4.24→+1.17 | 1 490 s |
| 3 | 2^32 | 0 | 4.575 | 0.9988 | 4.58→−2.78, 4.45→−0.34, 4.45→−0.69, 4.36→−1.66, 4.32→−0.68 | 1 488 s |
| **4** | 2^34 | **0** | 4.541 | 1.0020 | 4.54→−0.17, 4.51→−0.98, 4.40→+0.38, 4.29→+0.18, 4.24→+1.42 | 6 038 s |
| **5** | 2^34 | **0** | 4.386 | 0.9969 | 4.39→+0.04, 4.32→+1.78, 4.32→+1.38, 4.26→−0.17, 4.24→−0.66 | 6 051 s |

(Ensimmäinen luku on alkuperäinen |z|, toinen tuore z etumerkkeineen;
solut ja alkuperäiset etumerkit lokissa `gpu_lin.txt`.)
Yksikään R = 1..5 ei liputu; suurimmat solut eivät toistu tuoreella
otoksella (|z| ≤ 2.78). Yksittäisbittimaskien lineaarikorrelaatioita, joiden
|corr| ≥ 4.2e-5 (R = 4, 5) tai ≥ 8.4e-5 (R = 1..3), ei havaittu.

## 4. Lokit (sha256-etuliite)

| Loki | sha256 |
|---|---|
| `gpu_lin.txt` | `8f04665198b9` |
| `pr_aead_r8_64g.txt` | `752b8bbf0b80` |
| `pr_fwd_r3_16g.txt` | `4471127befe5` |
| `pr_fwd_r4_256g.txt` | `f659707c459d` |
| `pr_fwd_r5_128g.txt` | `1af0d70206a1` |
| `pr_inv_r3_16g.txt` | `8e1b830ab070` |
| `pr_inv_r4_64g.txt` | `f220f5edd2e1` |
| `pr_inv_r5_64g.txt` | `3c451442344f` |
| `pr_inv_r6_64g.txt` | `bf7da756e223` |
| `rot_n32.txt` | `a01044b9ba9e` |
| `smoke_inv_r4_2g.txt` | `b2fc0d3c53e0` |
