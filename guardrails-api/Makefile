.PHONY: help install install-dev test test-cov lint format type-check security-check clean docker-build docker-run docker-dev dev prod monitoring demo

# Default target
help:
	@echo "Available commands:"
	@echo "  install       Install production dependencies"
	@echo "  install-dev   Install development dependencies"
	@echo "  test          Run tests"
	@echo "  test-cov      Run tests with coverage"
	@echo "  lint          Run linting (ruff)"
	@echo "  format        Format code (black)"
	@echo "  type-check    Run type checking (mypy)"
	@echo "  security-check Run security analysis (bandit)"
	@echo "  clean         Clean up temporary files"
	@echo "  docker-build  Build Docker image"
	@echo "  docker-run    Run production Docker container"
	@echo "  docker-dev    Run development Docker container"
	@echo "  dev           Start development server"
	@echo "  prod          Start production server"
	@echo "  monitoring    Start monitoring stack"
	@echo "  demo          Run API demo"

# Development setup
install:
	pip install -r requirements.txt

install-dev:
	pip install -r requirements-dev.txt

# Testing
test:
	python -m pytest tests/ -v

test-cov:
	python -m pytest tests/ -v --cov=app --cov-report=term-missing --cov-report=html

# Code quality
lint:
	ruff check app/ tests/

format:
	black app/ tests/

type-check:
	mypy app/ --ignore-missing-imports

security-check:
	bandit -r app/

# Cleanup
clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	rm -rf .coverage htmlcov/ .pytest_cache/ .mypy_cache/ .ruff_cache/

# Docker commands
docker-build:
	docker build -t guardrails-api .

docker-run:
	docker run -p 8000:8000 guardrails-api

docker-dev:
	docker-compose --profile dev up guardrails-api-dev

# Server commands
dev:
	uvicorn app.main:app --reload --port 8001

prod:
	uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4

# Monitoring
monitoring:
	docker-compose --profile monitoring up -d

# Demo
demo:
	python demo.py

# All-in-one quality checks
check: lint type-check security-check test

# CI pipeline
ci: install-dev check test-cov