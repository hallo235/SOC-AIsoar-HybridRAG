# IAM and PostgreSQL Deployment Guide

The application uses PostgreSQL for IAM and SOAR operational persistence when `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, and `POSTGRES_PASSWORD` are configured. `IAM_DATABASE_URL` remains available as a compatibility override. SQLite is retained as a development/test fallback.

## Local environment

Copy `.env.example` to `.env` only when `.env` does not already exist. Set PostgreSQL credentials in `.env`; keep the file ignored by Git and do not place secrets in source code or command-line arguments. The currently configured local database password is local-only and must be replaced with a strong secret before VPS deployment.

```ini
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=soc_aisoar
POSTGRES_USER=<database-role>
POSTGRES_PASSWORD=<local-secret>
```

Apply migrations and initialize the IAM permission catalog:

```powershell
python -m soar.iam.cli check-db
python -m soar.iam.cli init-db
python -m soar.iam.cli bootstrap
```

`init-db` applies Alembic migrations for IAM and SOAR tables. `bootstrap` creates/updates system roles and permissions only; it does not create an account. Create the first administrator interactively:

```powershell
python -m soar.iam.cli create-admin --username <admin-name> --email <admin-email>
```

The CLI prompts for the password twice without echoing it or putting it in the command history. Additional users can be created with:

```powershell
python -m soar.iam.cli create-user --username <analyst-name> `
  --email <analyst-email> --roles TIER1_ANALYST
```

Initial least-privilege roles include `SUPER_ADMIN`, `TIER1_ANALYST`, and `SOAR_OPERATOR`. Assign only the role required for a user's duties. No fixed/default administrator password is seeded.

The legacy recommendation import is separate and explicit:

```powershell
python -m soar.iam.cli import-recommendations
```

It reads `data/recommendations.db` in read-only mode and can be rerun safely. It does not import graph data or vector embeddings.

## VPS deployment

- Use a dedicated PostgreSQL database and a non-superuser application account.
- Restrict database ingress to the application host/private network; require TLS and certificate validation for remote connections.
- Inject a unique strong password from a secret manager or protected service environment. Do not copy the local password to a VPS.
- Apply migrations and bootstrap the role/permission catalog before starting the application.
- Create the first administrator using an interactive terminal or a controlled secret-injection process; do not use a fixed password in deployment scripts.
- Verify `python -m alembic current`, `python -m soar.iam.cli check-db`, API health, and a tested backup/restore before accepting live alerts.

See [PostgreSQL Architecture and Operations](POSTGRESQL_ARCHITECTURE.md) for the ERD, table specifications, migration workflow, backup/restore, and operational data boundaries.
