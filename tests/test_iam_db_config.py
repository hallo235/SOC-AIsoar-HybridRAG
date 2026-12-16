import pytest
from sqlalchemy import URL

from soar.iam.db import get_database_url


def test_postgres_url_uses_psycopg_and_keeps_credentials_escaped():
    url = get_database_url({
        "POSTGRES_HOST": "localhost",
        "POSTGRES_PORT": "5432",
        "POSTGRES_DB": "soc_aisoar",
        "POSTGRES_USER": "postgres",
        "POSTGRES_PASSWORD": "p@ss/word",
    })

    assert isinstance(url, URL)
    assert url.drivername == "postgresql+psycopg"
    assert url.username == "postgres"
    assert url.password == "p@ss/word"
    assert url.host == "localhost"
    assert url.port == 5432
    assert url.database == "soc_aisoar"
    assert "p@ss/word" not in url.render_as_string(hide_password=True)


def test_legacy_postgres_url_uses_psycopg3_driver():
    url = get_database_url({
        "IAM_DATABASE_URL": "postgresql://soc_user:soc_password@localhost:5432/soc_aisoar",
    })

    assert url.drivername == "postgresql+psycopg"
    assert url.database == "soc_aisoar"


def test_partial_postgres_configuration_fails_explicitly():
    with pytest.raises(RuntimeError, match="POSTGRES_PASSWORD"):
        get_database_url({
            "POSTGRES_HOST": "localhost",
            "POSTGRES_PORT": "5432",
            "POSTGRES_DB": "soc_aisoar",
            "POSTGRES_USER": "postgres",
        })


def test_sqlite_remains_the_default_without_database_settings():
    url = get_database_url({})

    assert url.get_backend_name() == "sqlite"
