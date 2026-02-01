.PHONY: install uninstall test clean build-deb install-deb

# Variables
PYTHON = python3
PIP = pip3
PACKAGE_NAME = primers-security
VERSION = 1.0.0
DEB_PACKAGE = $(PACKAGE_NAME)_$(VERSION)_all.deb

# Default target
all: install

# Install the package in development mode
dev-install:
	$(PIP) install -e .

# Install production dependencies
install:
	$(PIP) install -r requirements.txt

# Run tests
test:
	pytest tests/

# Run linter
lint:
	flake8 src/primers

# Build the DEB package
build-deb:
	dpkg-buildpackage -b -us -uc
	mv ../$(DEB_PACKAGE) .

# Install the DEB package
install-deb: build-deb
	sudo dpkg -i $(DEB_PACKAGE)
	sudo apt-get install -f

# Uninstall the package
uninstall:
	$(PIP) uninstall -y $(PACKAGE_NAME)

# Clean build artifacts
clean:
	rm -rf build/ dist/ *.egg-info/ __pycache__/ .pytest_cache/
	find . -type d -name '__pycache__' -exec rm -rf {} +
	find . -type f -name '*.py[co]' -delete

# Run security checks
security:
	bandit -r src/primers
	safety check

# Run all checks
check: lint test security

# Create a new release
release: clean check build-deb
	# Tag the release
	git tag -a v$(VERSION) -m "Release v$(VERSION)"
	git push --tags

# Run the application
run:
	primers --help

# Show help
help:
	@echo "Available targets:"
	@echo "  install     - Install production dependencies"
	@echo "  dev-install - Install in development mode"
	@echo "  test        - Run tests"
	@echo "  lint        - Run linter"
	@echo "  build-deb   - Build DEB package"
	@echo "  install-deb - Install DEB package"
	@echo "  uninstall   - Uninstall the package"
	@echo "  clean       - Remove build artifacts"
	@echo "  security    - Run security checks"
	@echo "  check       - Run all checks"
	@echo "  release     - Create a new release"
	@echo "  run         - Run the application"
	@echo "  help        - Show this help"
