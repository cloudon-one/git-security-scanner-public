.PHONY: tools build test scan
IMAGE_NAME := git-security-scanner
VERSION := v3.0.0

tools:
	./scripts/build-tools.sh

build:
	docker build -t $(IMAGE_NAME):$(VERSION) .

test:
	python3 -m unittest discover tests

scan:
	@out=$$(mktemp -d); echo "Reports in $$out"; \
	docker run --rm --user "$$(id -u):$$(id -g)" \
	  -v "$$(pwd):/scan:ro" -v "$$out:/reports" \
	  $(IMAGE_NAME):$(VERSION) all
