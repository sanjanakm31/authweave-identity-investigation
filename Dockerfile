# Build the React/TypeScript application with the current supported Vite toolchain.
FROM node:22-alpine AS frontend-build
WORKDIR /build/frontend
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Runtime image: a single FastAPI service serves the API and compiled frontend.
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=10000
WORKDIR /app/backend
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=frontend-build /build/frontend/dist /app/frontend/dist
RUN chmod +x ./entrypoint.sh && useradd --create-home --uid 10001 authweave && chown -R authweave:authweave /app
USER authweave
EXPOSE 10000
ENTRYPOINT ["./entrypoint.sh"]
CMD ["web"]
