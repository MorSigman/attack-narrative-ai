.PHONY: install dashboard api test evaluate lint clean

install:
	pip install -r requirements.txt

dashboard:
	streamlit run app/dashboard.py

api:
	uvicorn src.api.main:app --reload --port 8000

test:
	pytest tests/ -v

evaluate:
	python -m src.evaluation.evaluate_detection
	python -m src.evaluation.evaluate_summaries

lint:
	flake8 src/ tests/ app/ --max-line-length=120

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; \
	find . -name "*.pyc" -delete 2>/dev/null; \
	rm -rf .pytest_cache .coverage htmlcov; \
	echo "Clean complete."
