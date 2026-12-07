# 3. Classification & device demo

**Owner: Nick Komons**

The core machine-learning pipeline: builds the family dataset from the protocol
and timing features, runs 5-fold cross-validation across classifiers and feature
sets, and reports accuracy, macro-F1, the timing confusion matrix, and feature
importances. The demo shows how an identification maps to a device and its
candidate CVEs.

## Files
- `ml_pipeline.py`: family identification. Cross-validation covers the 6
  libraries with per-sample timing (BoringSSL has a ClientHello capture but no
  timing runs); it also checks that all 7 protocol fingerprints are distinct. Random Forest and
  Gradient Boosting on protocol features; kNN and SVM on timing; Random Forest
  on the combination. Writes the dataset and results used by the report and by
  module 4.
- `bulb_demo.py`: device-identification demo. **No traffic is captured from a
  physical bulb.** Each board is mapped to the library it is documented to ship
  (ESP32/ESP-IDF -> mbedTLS, ESP8266/Tasmota -> BearSSL); that library's lab
  ClientHello stands in for the bulb's, is classified, and the result is mapped
  to candidate CVEs. Capturing from real hardware is future work.

## Inputs / outputs
- in: `data/protocol_features.json`, `data/handshake_timing.json`
- out: `data/family_dataset.csv`, `data/family_results.json`

## Run
```bash
python 3_classification/ml_pipeline.py   # -> family_dataset.csv, family_results.json
python 3_classification/bulb_demo.py     # prints identification + CVEs
```
Runs from the committed data with no TLS builds required.
