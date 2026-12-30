# Development tasks. Run `just` to list them (https://just.systems).

default:
    @just --list

# Start the local OpenID Connect provider (Dex): admin@example.com / password
dev-up:
    docker compose -f dev/docker-compose.yml up -d dex

dev-down:
    docker compose -f dev/docker-compose.yml down

# Create sample folders used by dev/config.toml
dev-data:
    mkdir -p dev/data /tmp/fileport-dev/samples/docs /tmp/fileport-dev/inbox/drop
    echo "Hello from fileport" > /tmp/fileport-dev/samples/hello.txt
    head -c 5000000 /dev/urandom > /tmp/fileport-dev/samples/docs/random.bin

# Build the admin UI into web/admin/dist (embedded into the server binary)
web:
    cd web/admin && npm ci --no-audit --no-fund && npm run build

# Run the server against dev/config.toml (admin UI: http://localhost:8081,
# also without Dex: dev / development-only)
run: dev-data
    cargo run -p fileport-server -- --config dev/config.toml

# Admin UI with hot reload on http://localhost:5173 (needs `just run` as well)
web-dev:
    cd web/admin && npm run dev

test:
    cargo test --workspace

# Server tests against the PostgreSQL from dev/docker-compose.yml
test-postgres:
    docker compose -f dev/docker-compose.yml --profile postgres up -d postgres
    FILEPORT_TEST_DATABASE_URL=postgres://fileport:fileport@127.0.0.1:5432/fileport \
        cargo test -p fileport-server --tests

# Everything CI checks
check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cd web/admin && npm run check
    for v in charts/fileport/ci/*.yaml; do helm lint charts/fileport --strict -f "$v"; done

image tag="fileport:dev":
    docker build -t {{tag}} .
