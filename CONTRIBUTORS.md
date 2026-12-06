# Contributors and ownership

Four team members, four modules. Each person owns, commits, and is responsible
for one module and its outputs. Adjust this table if your actual division of
labor differs, then update `.github/CODEOWNERS` to match.

| Module | Owner | Files | Produces |
|--------|-------|-------|----------|
| `1_capture/` — Data collection & feature extraction | **Brendan Greenberg** | `parse_features.py`, `clients/*`, `capture_handshakes.sh` | `caps/*.pcap`, `data/protocol_features.json` |
| `2_measurement/` — Timing & build measurement | **Ot Moya Vidal** | `measure_timing.py`, `measure_aesni.py`, `version_experiment.py`, `gen_cert.sh` | `data/handshake_timing.json`, `data/aesni_timing.json`, `data/version_*.{json,csv}`, `vcaps/*` |
| `3_classification/` — ML pipeline & demo | **Nick Kennedy Komons** | `ml_pipeline.py`, `bulb_demo.py` | `data/family_dataset.csv`, `data/family_results.json` |
| `4_robustness_viz/` — Robustness & figures | **Kyle Neid** | `jitter_experiment.py`, `q2_experiments.py`, `q3_experiment.py`, `make_plots.py`, `make_all_plots.py` | `data/jitter*.json`, `data/scalability_results.json`, `data/q3_results.json`, `figures/*` |

## How the modules depend on each other

The pipeline runs left to right; each module consumes the previous one's output,
which is what makes this a genuinely collaborative codebase rather than four
isolated scripts:

```
1_capture ─ protocol_features.json ─┐
2_measurement ─ handshake_timing ───┤
                                     ├─▶ 3_classification ─ family_dataset.csv ─▶ 4_robustness_viz ─▶ figures/
                                     ┘
```

Shared, generated artifacts (`data/`, `figures/`, `caps/`, `vcaps/`) are not
owned by any single person; whoever's script writes a file is responsible for it.
