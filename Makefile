.PHONY: up down logs test lint backend frontend clean
up:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f web worker

test:
	cd backend && python -m pytest

backend:
	cd backend && uvicorn app.main:app --reload --port 8000

frontend:
	cd frontend && npm run dev

clean:
	docker compose down -v
