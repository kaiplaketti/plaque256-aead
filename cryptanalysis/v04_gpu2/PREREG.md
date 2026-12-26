# PLAQUE-256 v0.4.0 (V04_Y2): GPU-patteri `v04_gpu2` – esirekisteröinti

Päivämäärä 2026-12-26, haara `v0.4-gpu-multibit` (mainista `64757fc`).
Tämä tiedosto, `gpu_multi.py` ja `run_all.sh` committoidaan ennen
täysimittaisia ajoja; tulokset kirjataan `REPORT.md`:hen. Testit ovat
tilastollisia testejä annetuilla otoskooilla ja maskijoukoilla, eivät
turvallisuustodiste. Vakioita, kynnyksiä, siemeniä, maskijoukkoa tai
otoskokoja ei muuteta tulosten perusteella.

## 0. Määritelmät

- Permutaatio: sama `perm_fwd(s, R)` kuin `cryptanalysis/v04_night/gpu_lin.py`
  (CUDA-ydin, R-kierroksinen versio kuten `v040_overnight.c`). Itsetesti:
  `perm_fwd(bytes(range(64)), R)` = REF4 / REF5 / REF8 (`ref/plaque256_ref.py`).
- Maskiperhe F, 1 012 maskia, sama indeksointi syöte- ja lähtöpuolella
  (bitti 32·w + b, sana w = 0..15, bitti b = 0..31):
  - 512 yksittäisbittiä (w, b);
  - 496 vierekkäistä bittiparia saman sanan sisällä (w, i) ⊕ (w, i+1), i = 0..30;
  - 4 rivin bitti-0-pariteettia (4j, 0) ⊕ (4j+1, 0) ⊕ (4j+2, 0), j = 0..3,
    eli rivin j sanojen a, b, c bitti 0 (käyttäjän lisäys suunnitelmaan
    ennen yhtäkään ajoa).
  Itsetesti: maskiarvot 1 024 satunnaistilalla = numpy-laskenta.

## 1. Testi 1: monibittinen lineaariskannaus

x tasainen (SplitMix64-laskuri, avain siemenestä `0x7630346700000001` ja R:stä),
y = P_R(x). Kaikki 1 012 × 1 012 = 1 024 144 paria (u, v):
`corr = (1/N) Σ (−1)^(u(x) ⊕ v(y))`, `z = corr·√N` (matriisitulo, float32-erät
2^18 riviä, tarkka; summat float64). R liputetaan, jos max |z| > 5.735
(kaksisuuntainen Bonferroni, 1 024 144 solua, α = 0.01).
Otoskoot: R = 0 (kontrolli) 2^20, R = 1 (kontrolli) 2^28, **R = 4, 5, 6: N = 2^32**.
Havaittava |corr| kynnyksellä N = 2^32: 8.7e-5.

## 2. Testi 2: differentiaali-lineaariskannaus

32 syöte-eroa D: kunkin sanan MSB (bitti 31) ja LSB (bitti 0). x tasainen
(avain siemenestä `0x7630346700000003`, R:stä ja D:stä), y = P_R(x),
y' = P_R(x ⊕ D); lähtömaskit F: `corr(D, v) = (1/N) Σ (−1)^(v(y) ⊕ v(y'))`.
32 × 1 012 = 32 384 solua / R; R liputetaan, jos max |z| > 5.118
(kaksisuuntainen Bonferroni, α = 0.01).
Otoskoot: R = 2 (kontrolli) 2^20, **R = 3, 4, 5: N = 2^28**.
Havaittava |corr| kynnyksellä N = 2^28: 3.1e-4.

## 3. Varmistus

Kunkin R:n 5 suurinta |z|-solua mitataan uudelleen tuoreilla avaimilla
(siemenet `0x7630346700000002` lin, `0x7630346700000004` DL) samalla N:llä;
tuoreet z-arvot raportoidaan ilman lisäsääntöä.

## 4. Savutestit ennen lukitusta

`gpu_multi.py selftest` PASS; `lin 0 20`, `lin 1 22`, `lin 4 24`, `dl 2 20`,
`dl 4 22` ajettu ajoituksia varten (`lin` 2^24, R = 4: 13 s; `dl` 2^22, R = 4:
17 s). `clin`-ydin toistaa täyden skannauksen z-arvot (N = 2^22, R = 3,
5 solua) tarkasti. Savutestien tuloksia ei käytetä tuloksina.

## 5. Ajo

`run_all.sh` (peräkkäin yhdellä GPU:lla), loki `logs/gpu_multi.txt`
(ei gitissä). Arvioitu kesto noin 4 h.
