"""Config: defaults, env-var loading, and the argparse overlay."""

from pathlib import Path

import pytest

from kirov_session_manager.config import _DATA_DIR, Config


def test_defaults_without_env() -> None:
    cfg = Config.from_env(env={})
    assert cfg.cli_db.name == 'data.sqlite3'
    assert cfg.ded_profile == _DATA_DIR / 'chrome-profile'
    assert cfg.state_file == _DATA_DIR / 'refresh-state.json'
    assert cfg.refresh_ttl_hours == 8.0  # noqa: PLR2004 -- documented default
    assert cfg.region == ''
    assert cfg.start_url == ''
    assert not hasattr(cfg, 'scopes')  # scopes are fixed per app, not configuration
    assert cfg.profile_arn == ''
    assert cfg.browser_channel == 'chrome'
    assert cfg.debug_shot.name == 'renew_approve_debug.png'
    assert cfg.ide_token_file.name == 'kiro-auth-token.json'
    assert cfg.ide_profile_file.name == 'profile.json'
    assert cfg.ide_app_dir.name == 'Kiro'  # %APPDATA%\Kiro or ~/.config/Kiro
    # The CLI store dir casing differs per OS (Kiro-Cli on Windows, kiro-cli on Linux).
    assert cfg.cli_db.parent.name.lower() == 'kiro-cli'


def test_env_overrides_every_field() -> None:
    cfg = Config.from_env(
        env={
            'KIRO_CLI_DB': r'X:\store.sqlite3',
            'KIRO_REFRESH_PROFILE': r'X:\profile',
            'KIRO_STATE': r'X:\state.json',
            'KIRO_REFRESH_TTL_HOURS': '12.5',
            'KIRO_REGION': 'us-east-1',
            'KIRO_START_URL': 'https://other.awsapps.com/start/',
            'KIRO_PROFILE_ARN': 'arn:aws:codewhisperer:eu-central-1:1:profile/Z',
            'KIRO_IDE_TOKEN_FILE': r'X:\ide\kiro-auth-token.json',
            'KIRO_IDE_PROFILE_FILE': r'X:\ide\profile.json',
            'KIRO_IDE_APP_DIR': r'X:\ide\app',
            'KIRO_BROWSER': 'msedge',
        },
    )
    assert cfg.cli_db == Path(r'X:\store.sqlite3')
    assert cfg.ded_profile == Path(r'X:\profile')
    assert cfg.state_file == Path(r'X:\state.json')
    assert cfg.refresh_ttl_hours == 12.5  # noqa: PLR2004 -- the env value above
    assert cfg.region == 'us-east-1'
    assert cfg.start_url == 'https://other.awsapps.com/start/'
    assert cfg.profile_arn == 'arn:aws:codewhisperer:eu-central-1:1:profile/Z'
    assert cfg.ide_token_file == Path(r'X:\ide\kiro-auth-token.json')
    assert cfg.ide_profile_file == Path(r'X:\ide\profile.json')
    assert cfg.ide_app_dir == Path(r'X:\ide\app')
    assert cfg.browser_channel == 'msedge'


def test_scope_env_vars_are_ignored() -> None:
    """Scopes are fixed per Kiro app; a stray KIRO_SCOPES must not change anything."""
    assert Config.from_env(env={'KIRO_SCOPES': 'evil:scope'}) == Config.from_env(env={})


def test_from_env_reads_process_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('KIRO_REGION', 'eu-west-1')
    assert Config.from_env().region == 'eu-west-1'
