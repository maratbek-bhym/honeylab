from honeylab import secrets


def test_env_wins_over_file(tmp_path, monkeypatch):
    (tmp_path / "anon_salt").write_text("from-file\n", encoding="utf-8")
    monkeypatch.setattr(secrets, "SECRETS_DIR", tmp_path)
    monkeypatch.setenv("ANON_SALT", "from-env")
    assert secrets.secret("ANON_SALT") == "from-env"


def test_file_used_when_env_empty(tmp_path, monkeypatch):
    (tmp_path / "anon_salt").write_text("from-file\n", encoding="utf-8")
    monkeypatch.setattr(secrets, "SECRETS_DIR", tmp_path)
    monkeypatch.setenv("ANON_SALT", "")
    assert secrets.secret("ANON_SALT") == "from-file"


def test_missing_secret_is_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets, "SECRETS_DIR", tmp_path)
    monkeypatch.delenv("QUARANTINE_PASSWORD", raising=False)
    assert secrets.secret("QUARANTINE_PASSWORD") == ""


def test_database_url_built_from_secret(tmp_path, monkeypatch):
    (tmp_path / "postgres_password").write_text("s3cret", encoding="utf-8")
    monkeypatch.setattr(secrets, "SECRETS_DIR", tmp_path)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("POSTGRES_PASSWORD", raising=False)
    monkeypatch.setenv("POSTGRES_HOST", "db")
    assert secrets.database_url() == "postgresql+psycopg://honeylab:s3cret@db:5432/honeylab"


def test_explicit_database_url_wins(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///x.db")
    monkeypatch.setenv("POSTGRES_HOST", "db")
    assert secrets.database_url() == "sqlite:///x.db"


def test_compose_needs_no_env_file():
    import re
    from pathlib import Path

    import yaml

    text = (Path(__file__).parents[1] / "docker-compose.yml").read_text(encoding="utf-8")
    assert not re.search(r"\$\{\w+:\?", text), "обязательные переменные мешают docker compose up"
    services = yaml.safe_load(text)["services"]
    assert "secrets" not in str(services["cowrie"]), "ловушка не должна видеть секреты"
    assert services["db"]["depends_on"]["init"]["condition"] == "service_completed_successfully"
