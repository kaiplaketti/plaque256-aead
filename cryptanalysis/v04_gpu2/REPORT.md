# PLAQUE-256 v0.4.0 (V04_Y2): GPU-patteri `v04_gpu2` – tulokset

Esirekisteröinti `PREREG.md` ja koodi `gpu_multi.py`, `run_all.sh`
(commit `3dfdb30`, ennen täysimittaisia ajoja), haara `v0.4-gpu-multibit`.
Ajo: `cd cryptanalysis/v04_gpu2 && ./run_all.sh`, 2026-12-26T09:44:41Z –
14:43:48Z, RTX 3060 Laptop, CuPy 14.2, exit code 0.
Loki `logs/gpu_multi.txt` (ei gitissä), 114 riviä,
sha256 `549b494cbe46c62716d19eb3b5ffd1e1b93bc00030a5d4c8c8933c3460962084`.
Siemenet: lin `0x7630346700000001` (tuore `…02`), DL `0x7630346700000003`
(tuore `…04`), kuten PREREG 1–3.

## 1. Virheet ja rajoitteet (ensin)

- Yksikään ajo ei epäonnistunut; jokainen ajo aloitti itsetestillä
  (REF4 / REF5 / REF8 ja 1 012 maskin arvot vs. numpy), kaikki PASS.
- **DL R = 3 on esirekisteröidyn säännön mukaan FLAGGED** (1 solu,
  |z| 5.523 > 5.118). Solu ei toistunut tuoreella avaimella (z +0.465).
  PREREG 3 ei anna tuoreelle z:lle päätössääntöä, joten luokitusta ei muuteta;
  odotettu väärän liputuksen todennäköisyys on α = 0.01 per R.
- **LIN R = 1 (kontrolli) liputti 4 solua**, kaikki käyttäjän lisäämistä
  rivipariteettimaskeista; kaikki toistuivat tuoreella avaimella. Tämä on
  1 kierroksen ilmiö; sen rakennetta ei analysoitu tässä patterissa.
- Maskiperhe on rajattu: yksittäisbitit, saman sanan vierekkäiset bittiparit
  ja 4 rivin bitti-0-pariteettia. Muita monibittimaskeja ei testattu.
- DL-erot ovat vain 32 yhden bitin eroa (kunkin sanan MSB ja LSB).
- Havaintoraja: lin N = 2^32 |corr| ≈ 8.7e-5, DL N = 2^28 |corr| ≈ 3.1e-4
  (5.735 / 2^16 ja 5.118 / 2^14). Pienempiä korrelaatioita ei voida sulkea pois.
- Testit ovat tilastollisia testejä avaimettomalle permutaatiolle; ne eivät
  ole hyökkäyksiä eivätkä todista turvamarginaalia.

## 2. Monibittinen lineaariskannaus (1 024 144 solua / R, kynnys |z| > 5.735)

| R | N | Tila | Liputettu | max \|z\| | mean z² | Aika |
|---|---|---|---|---|---|---|
| 0 (kontrolli) | 2^20 | AJETTU | 1 012 (diagonaali) | 1024.000 | 1037.1424 | 1 s |
| 1 (kontrolli) | 2^28 | AJETTU | 4 | 16.164 | 1.0002 | 272 s |
| 4 | 2^32 | AJETTU | 0 | 5.499 | 0.9995 | 3 818 s |
| 5 | 2^32 | AJETTU | 0 | 5.202 | 1.0008 | 5 097 s |
| 6 | 2^32 | AJETTU | 0 | 5.182 | 1.0009 | 4 350 s |

R = 0: liputetut perheittäin 1→1: 512, 2→2: 496, row→row: 4 (identiteetti).
R = 1: kaikki 4 liputettua ovat row→1:

| Syötemaski | Lähtömaski | z | corr | tuore z |
|---|---|---|---|---|
| row1: a⊕b⊕c bitti 0 | w11.b0 | +16.164 | +9.866e-04 | +16.326 |
| row0: a⊕b⊕c bitti 0 | w7.b0 | +16.059 | +9.802e-04 | +14.388 |
| row3: a⊕b⊕c bitti 0 | w3.b0 | +15.567 | +9.501e-04 | +17.237 |
| row2: a⊕b⊕c bitti 0 | w15.b0 | +15.154 | +9.249e-04 | +15.947 |

Viides solu (w4.b6⊕b7 → w11.b17⊕b18, z +4.932) ei toistunut (tuore z +0.248).

Kohdekierrosten 5 suurinta solua ja tuoreet z-arvot:

| R | Solu | z | tuore z |
|---|---|---|---|
| 4 | w8.b18⊕b19 → w14.b7⊕b8 | +5.499 | +2.176 |
| 4 | w2.b10 → w8.b6⊕b7 | +4.887 | +0.372 |
| 4 | w6.b20⊕b21 → w5.b4 | −4.836 | −0.543 |
| 4 | w9.b24 → w4.b11 | +4.694 | +0.156 |
| 4 | w5.b18⊕b19 → w13.b8 | +4.598 | +1.419 |
| 5 | w13.b5 → w14.b10⊕b11 | +5.202 | −0.729 |
| 5 | w3.b5⊕b6 → w2.b19⊕b20 | +4.942 | −0.955 |
| 5 | w13.b25⊕b26 → w7.b13 | −4.732 | +0.583 |
| 5 | w6.b27⊕b28 → w13.b13⊕b14 | +4.552 | +0.274 |
| 5 | w12.b28⊕b29 → w14.b29 | +4.454 | −0.243 |
| 6 | w3.b13⊕b14 → w10.b14⊕b15 | +5.182 | +1.273 |
| 6 | w3.b8⊕b9 → w8.b7⊕b8 | −5.021 | −0.508 |
| 6 | w12.b19 → w14.b11 | +4.849 | −0.108 |
| 6 | w5.b6 → w1.b30 | −4.510 | −0.240 |
| 6 | w0.b15 → w13.b4 | −4.487 | +1.157 |

## 3. Differentiaali-lineaariskannaus (32 384 solua / R, kynnys |z| > 5.118)

| R | N | Tila | Liputettu | max \|z\| | mean z² | Aika |
|---|---|---|---|---|---|---|
| 2 (kontrolli) | 2^20 | AJETTU | 5 263 (single 2 673, pair 2 590, row 0) | 1024.000 | 160462.8217 | 5 s |
| 3 | 2^28 | AJETTU | **1 (FLAGGED)** | 5.523 | 0.9894 | 1 259 s |
| 4 | 2^28 | AJETTU | 0 | 4.369 | 1.0007 | 1 237 s |
| 5 | 2^28 | AJETTU | 0 | 4.363 | 1.0028 | 1 265 s |

| R | Solu | z | tuore z |
|---|---|---|---|
| 3 | dw1.b31 → w8.b12 | +5.523 | +0.465 |
| 3 | dw15.b0 → w15.b25⊕b26 | −4.066 | +1.277 |
| 3 | dw10.b0 → w13.b26⊕b27 | −3.946 | +2.000 |
| 3 | dw2.b31 → w6.b27⊕b28 | +3.916 | +0.602 |
| 3 | dw0.b31 → w4.b27⊕b28 | +3.848 | +0.493 |
| 4 | dw9.b0 → w5.b21 | −4.369 | −0.838 |
| 4 | dw1.b0 → w8.b3 | −4.223 | −0.192 |
| 4 | dw7.b31 → w0.b30 | +4.029 | −1.214 |
| 4 | dw2.b31 → w2.b15⊕b16 | −3.969 | +0.174 |
| 4 | dw1.b31 → w2.b13 | −3.911 | +1.323 |
| 5 | dw6.b0 → w0.b9⊕b10 | +4.363 | −1.853 |
| 5 | dw12.b31 → w4.b3⊕b4 | −4.107 | +1.169 |
| 5 | dw14.b0 → w10.b28⊕b29 | +3.972 | −0.469 |
| 5 | dw9.b0 → w4.b26 | +3.889 | +0.247 |
| 5 | dw8.b0 → w14.b12⊕b13 | −3.885 | −0.755 |

## 4. Luenta

- Kontrollit (lin R = 0, R = 1; DL R = 2) liputtuivat, eli skannaus havaitsee
  tunnetut matalan kierrosmäärän vaikutukset.
- Lin R = 4, 5, 6 (N = 2^32): ei liputuksia; mean z² ≈ 1; yksikään 5 suurimmasta
  solusta ei toistunut tuoreella avaimella (|tuore z| ≤ 2.18).
- DL R = 3: 1 liputettu solu sääntöjen mukaan, ei toistunut (tuore z +0.465);
  R = 4, 5: ei liputuksia, |tuore z| ≤ 1.85.
- Tulokset koskevat vain kuvattua maskiperhettä, eroja ja otoskokoja.
  Turvallisuusväitteitä ei tehdä.
