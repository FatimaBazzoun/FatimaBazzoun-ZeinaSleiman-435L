# Makefile - Service 9: Security Playbooks and Response Automation (Zeina Sleiman)
# Run from this directory with the virtual environment active.
PYTHON ?= python
PYB = $(PYTHON) -c "import sys; from pybuilder.cli import main; sys.exit(main())"
S2 = ..
ROOT = ../../..
IMAGE = sirms-zeina-playbooks:sprint2

.PHONY: help install build test coverage profile package clean docker-build

help:            ## Show the targets
	@echo "Targets: install build test coverage profile package clean docker-build"

install:         ## Install the runtime and development dependencies
	$(PYTHON) -m pip install -r $(S2)/requirements-dev.txt

build:           ## Compile the service sources (PyBuilder task: build)
	$(PYB) build

test:            ## Run the pytest suite of this service (PyBuilder task: test)
	$(PYB) test

coverage:        ## Run the tests with coverage (PyBuilder task: coverage)
	$(PYB) coverage

profile:         ## Run cProfile, line_profiler and memory_profiler on the fixed workload
	cd $(ROOT) && $(PYTHON) -m zeina_services.s2.profiling.run_profile playbooks after && $(PYTHON) -m zeina_services.s2.profiling.compare playbooks

package:         ## Build, test and create the zip in target/ (PyBuilder task: package)
	$(PYB) package

clean:           ## Delete target/ and the caches
	$(PYB) clean

docker-build:    ## Build the Docker image of this service
	DOCKER_BUILDKIT=1 docker build -t $(IMAGE) -f Dockerfile $(ROOT)
