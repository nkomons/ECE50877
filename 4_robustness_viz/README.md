# 4 · Robustness experiments & figures

**Owner: Kyle Neid**

The RQ2 / RQ3 experiments — how the fingerprint holds up under network jitter,
how many handshakes are needed, and whether it generalizes across build
environments — plus every figure in the report.

## Files
- `jitter_experiment.py` — timing accuracy vs multiplicative jitter (% of latency).
- `q2_experiments.py` — simulated network jitter (adds N(0, s) ms to each
  handshake time, s = 0–40 ms; not applied with `netem`) and sample
  scalability (averaging N handshakes). Produces the jitter results in the paper.
- `q3_experiment.py` — cross-environment: checks that the ClientHello
  fingerprint is identical across gcc-O3 / clang / gcc-O0 (ignoring the
  per-connection random, session id, and key share), and a transfer test: the version classifier is
  trained on the default gcc-O3 builds (1.1.1w / 3.0.13 / 3.3.2) and tested on
  OpenSSL 3.3.2 built with the two unseen toolchains (clang, gcc -O0).
- `jitter_experiment.py` output is plotted as `fig_jitter_pct.png`; the
  paper's jitter figure (`fig_jitter.png`, in ms) comes from `q2_experiments.py`.
- `make_plots.py` / `make_all_plots.py` — regenerate the ten figures into
  `figures/`.

## Inputs / outputs
- in: `data/family_dataset.csv`, `data/version_dataset.csv`, `vcaps/*`, built
  OpenSSL variants (for `q3_experiment.py`'s timing step only)
- out: `data/jitter_results.json`, `data/jitter_netem_results.json`,
  `data/scalability_results.json`, `data/q3_results.json`,
  `data/buildconfig_results.json`, `figures/*.png`

## Run
```bash
python 4_robustness_viz/jitter_experiment.py
python 4_robustness_viz/q2_experiments.py
python 4_robustness_viz/q3_experiment.py      # timing step needs the build env
python 4_robustness_viz/make_plots.py
python 4_robustness_viz/make_all_plots.py
```
Everything except `q3_experiment.py` runs from the committed data; that script
measures timing live, so it needs the built OpenSSL variants (its results are
committed in `data/q3_results.json`).

The scalability numbers come from one random seed (`default_rng(0)`); across
seeds the 12-handshake accuracy averages about 0.69 ± 0.02 (20 seeds; the
committed seed gives 0.73, the highest of them), so read the curve as a
trend, not as exact values. Run `ml_pipeline.py` (module 3) first — these read `family_dataset.csv`.
