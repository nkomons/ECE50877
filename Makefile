# Ghost in the Handshake — reproduce the analysis pipeline.
#
#   make figures   analysis-only: features -> ML -> robustness -> figures
#                  (runs from the committed caps/ and data/; no TLS builds needed)
#   make clean     remove generated figures
#
# The capture/measurement stages need the local toolchain; see ENVIRONMENT.md
# and run those scripts directly with GHOST_BUILD_ROOT set.

PY ?= python3

.PHONY: figures clean

figures:
	$(PY) 1_capture/parse_features.py
	$(PY) 3_classification/ml_pipeline.py
	$(PY) 4_robustness_viz/jitter_experiment.py
	$(PY) 4_robustness_viz/q2_experiments.py
	$(PY) 4_robustness_viz/make_plots.py
	$(PY) 4_robustness_viz/make_all_plots.py
	@echo "figures/ regenerated"

clean:
	rm -f figures/*.png
