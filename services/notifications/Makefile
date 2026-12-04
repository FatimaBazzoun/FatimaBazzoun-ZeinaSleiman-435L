PYTHON ?= python
PYB = "$(PYTHON)" -c "from pybuilder.cli import main; main()"

.PHONY: install build test clean package

install:
	"$(PYTHON)" -m pip install -r requirements-dev.txt

build:
	$(PYB) build_notifications

test:
	$(PYB) test_notifications

clean:
	$(PYB) clean

package:
	$(PYB) package_notifications
