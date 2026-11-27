.DEFAULT_GOAL := help
PY ?= python3
COMPOSE := docker compose
DATA ?= $(HOME)/5g-cgad
OUT ?= work
RATES ?= 250 500 750 1000 1250 1500 2000 3000

.PHONY: help test eval offline comparators fetch-data external build lab-up live timing lab-down figures paper clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

# ---- offline (no 5G core, no root) ------------------------------------------------
test: ## Unit tests
	cd detector && $(PY) -m pytest tests/ -q

eval: ## Development benchmark, seeds 1337 and 1-4 -> eval/RESULTS.md
	$(PY) eval/run_eval.py --seeds 1337,1,2,3,4 --benign 600 --per-class 120

offline: ## Every offline experiment of the paper -> $(OUT)/offline (Docker for the Scapy 2.4.4 runs)
	PY=$(PY) scripts/offline_all.sh $(OUT)/offline

comparators: ## Zeek, Suricata and tshark on the class captures and test packets (after make offline) -> $(OUT)/comparators
	PY=$(PY) scripts/comparators.sh $(OUT)/comparators $(OUT)/offline/fixtures

# ---- external captures --------------------------------------------------------------
fetch-data: ## Download and verify the 5G-CGAD deposit into $(DATA) (~6.9 GB)
	$(PY) eval/experiments/fetch_5gcgad.py $(DATA)

external: ## Score the 5G-CGAD captures -> $(OUT)/external (several hours)
	PY=$(PY) scripts/external_5gcgad.sh $(DATA) $(OUT)/external

# ---- isolated live lab (Linux host with Docker >= 28.1, /dev/net/tun, sudo) ----------
build: ## Build the lab images
	$(COMPOSE) build
	$(COMPOSE) --profile tools build injector

lab-up: ## Start the lab and record isolation evidence -> $(OUT)/lab
	scripts/lab_up.sh $(OUT)/lab

live: ## The five live runs of the paper -> $(OUT)/lab/runs
	PY=$(PY) scripts/live_series.sh $(OUT)/lab/runs

timing: ## Service time and sustained load on an idle host -> $(OUT)/timing
	PY=$(PY) scripts/timing.sh $(OUT)/timing "$(RATES)" 30

lab-down: ## Stop the lab (add ARGS=--clean to remove volumes)
	scripts/lab_down.sh $(ARGS)

# ---- paper ------------------------------------------------------------------------------
figures: ## Figures from results/ -> paper/figures/
	$(PY) paper/build_figures.py

paper: figures ## Manuscript from results/ -> paper/manuscript.docx and .pdf (LibreOffice)
	$(PY) paper/build_paper.py
	cd paper && soffice --headless --convert-to pdf manuscript.docx

clean: ## Remove local working outputs
	rm -rf $(OUT) eval/RESULTS.md eval/metrics.json
