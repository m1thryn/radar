from pathlib import Path

from radar.config import Config


def test_config_loads_values_from_env_file(tmp_path, monkeypatch):
    config_file = tmp_path / "radar.env"
    cache_path = tmp_path / "cache.sqlite3"
    config_file.write_text(
        "\n".join(
            [
                "RADAR_VIRUSTOTAL_KEY=file-key",
                "RADAR_VIEWDNS_KEY=viewdns-file-key",
                "RADAR_GREYNOISE_KEY=greynoise-file-key",
                "RADAR_ABUSECH_KEY=abusech-file-key",
                "RADAR_PULSEDIVE_KEY=pulsedive-file-key",
                "RADAR_SHODAN_KEY=shodan-file-key",
                "RADAR_URLSCAN_KEY=urlscan-file-key",
                f"RADAR_CACHE_PATH={cache_path}",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RADAR_CONFIG_PATH", str(config_file))
    monkeypatch.delenv("RADAR_VIRUSTOTAL_KEY", raising=False)
    monkeypatch.delenv("RADAR_VIEWDNS_KEY", raising=False)
    monkeypatch.delenv("RADAR_GREYNOISE_KEY", raising=False)
    monkeypatch.delenv("RADAR_ABUSECH_KEY", raising=False)
    monkeypatch.delenv("RADAR_PULSEDIVE_KEY", raising=False)
    monkeypatch.delenv("RADAR_SHODAN_KEY", raising=False)
    monkeypatch.delenv("RADAR_URLSCAN_KEY", raising=False)
    monkeypatch.delenv("RADAR_CACHE_PATH", raising=False)

    config = Config.from_env()

    assert config.virustotal_api_key == "file-key"
    assert config.viewdns_api_key == "viewdns-file-key"
    assert config.greynoise_api_key == "greynoise-file-key"
    assert config.abusech_api_key == "abusech-file-key"
    assert config.pulsedive_api_key == "pulsedive-file-key"
    assert config.shodan_api_key == "shodan-file-key"
    assert config.urlscan_api_key == "urlscan-file-key"
    assert config.cache_path == cache_path
    assert config.config_path == config_file


def test_environment_overrides_env_file(tmp_path, monkeypatch):
    config_file = tmp_path / "radar.env"
    config_file.write_text(
        "\n".join(
            [
                "RADAR_VIRUSTOTAL_KEY=file-key",
                "RADAR_VIEWDNS_KEY=viewdns-file-key",
                "RADAR_GREYNOISE_KEY=greynoise-file-key",
                "RADAR_ABUSECH_KEY=abusech-file-key",
                "RADAR_PULSEDIVE_KEY=pulsedive-file-key",
                "RADAR_SHODAN_KEY=shodan-file-key",
                "RADAR_URLSCAN_KEY=urlscan-file-key",
                "RADAR_CACHE_PATH=/tmp/file-cache.sqlite3",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RADAR_CONFIG_PATH", str(config_file))
    monkeypatch.setenv("RADAR_VIRUSTOTAL_KEY", "env-key")
    monkeypatch.setenv("RADAR_VIEWDNS_KEY", "viewdns-env-key")
    monkeypatch.setenv("RADAR_GREYNOISE_KEY", "greynoise-env-key")
    monkeypatch.setenv("RADAR_ABUSECH_KEY", "abusech-env-key")
    monkeypatch.setenv("RADAR_PULSEDIVE_KEY", "pulsedive-env-key")
    monkeypatch.setenv("RADAR_SHODAN_KEY", "shodan-env-key")
    monkeypatch.setenv("RADAR_URLSCAN_KEY", "urlscan-env-key")
    monkeypatch.setenv("RADAR_CACHE_PATH", str(tmp_path / "env-cache.sqlite3"))

    config = Config.from_env()

    assert config.virustotal_api_key == "env-key"
    assert config.viewdns_api_key == "viewdns-env-key"
    assert config.greynoise_api_key == "greynoise-env-key"
    assert config.abusech_api_key == "abusech-env-key"
    assert config.pulsedive_api_key == "pulsedive-env-key"
    assert config.shodan_api_key == "shodan-env-key"
    assert config.urlscan_api_key == "urlscan-env-key"
    assert config.cache_path == tmp_path / "env-cache.sqlite3"


def test_env_file_accepts_comments_and_quoted_values(tmp_path, monkeypatch):
    config_file = tmp_path / "radar.env"
    config_file.write_text(
        """
        # Radar config
        RADAR_VIRUSTOTAL_KEY="quoted-key"
        IGNORED_LINE
        """,
        encoding="utf-8",
    )
    monkeypatch.setenv("RADAR_CONFIG_PATH", str(config_file))
    monkeypatch.delenv("RADAR_VIRUSTOTAL_KEY", raising=False)
    monkeypatch.delenv("RADAR_VIEWDNS_KEY", raising=False)
    monkeypatch.delenv("RADAR_GREYNOISE_KEY", raising=False)
    monkeypatch.delenv("RADAR_ABUSECH_KEY", raising=False)
    monkeypatch.delenv("RADAR_PULSEDIVE_KEY", raising=False)
    monkeypatch.delenv("RADAR_SHODAN_KEY", raising=False)
    monkeypatch.delenv("RADAR_URLSCAN_KEY", raising=False)
    monkeypatch.delenv("RADAR_CACHE_PATH", raising=False)

    assert Config.from_env().virustotal_api_key == "quoted-key"


def test_missing_env_file_uses_defaults(tmp_path, monkeypatch):
    config_file = tmp_path / "missing.env"
    monkeypatch.setenv("RADAR_CONFIG_PATH", str(config_file))
    monkeypatch.delenv("RADAR_VIRUSTOTAL_KEY", raising=False)
    monkeypatch.delenv("RADAR_VIEWDNS_KEY", raising=False)
    monkeypatch.delenv("RADAR_GREYNOISE_KEY", raising=False)
    monkeypatch.delenv("RADAR_ABUSECH_KEY", raising=False)
    monkeypatch.delenv("RADAR_PULSEDIVE_KEY", raising=False)
    monkeypatch.delenv("RADAR_SHODAN_KEY", raising=False)
    monkeypatch.delenv("RADAR_URLSCAN_KEY", raising=False)
    monkeypatch.delenv("RADAR_CACHE_PATH", raising=False)

    config = Config.from_env()

    assert config.virustotal_api_key is None
    assert config.viewdns_api_key is None
    assert config.greynoise_api_key is None
    assert config.abusech_api_key is None
    assert config.pulsedive_api_key is None
    assert config.shodan_api_key is None
    assert config.urlscan_api_key is None
    assert config.cache_path == Path.home() / ".cache" / "radar" / "provider_cache.sqlite3"
