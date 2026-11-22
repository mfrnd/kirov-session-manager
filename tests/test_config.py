"""Config: defaults, env-var loading, and the argparse overlay."""

from pathlib import Path

import pytest

from kirov_session_manager.config import _DATA_DIR, Config, parse_scopes


def test_defaults_without_env() -> None:
    cfg = Config.from_env(env={})
    assert cfg.db.name == 'data.sqlite3'
    assert cfg.ded_profile == _DATA_DIR / 'chrome-profile'
    assert cfg.state_file == _DATA_DIR / 'refresh-state.json'
    assert cfg.refresh_ttl_hours == 8.0  # noqa: PLR2004 -- documented default
    assert cfg.region == ''
    assert cfg.start_url == ''
    assert 'codewhisperer:completions' in cfg.scopes
    assert cfg.profile_arn == ''
    assert cfg.debug_shot.name == 'renew_approve_debug.png'


def test_env_overrides_every_field() -> None:
    cfg = Config.from_env(
        env={
            'KIRO_DB': r'X:\store.sqlite3',
            'KIRO_REFRESH_PROFILE': r'X:\profile',
            'KIRO_STATE': r'X:\state.json',
            'KIRO_REFRESH_TTL_HOURS': '12.5',
            'KIRO_REGION': 'us-east-1',
            'KIRO_START_URL': 'https://other.awsapps.com/start/',
            'KIRO_SCOPES': 'a:b, c:d  e:f',
            'KIRO_PROFILE_ARN': 'arn:aws:codewhisperer:eu-central-1:1:profile/Z',
        },
    )
    assert cfg.db == Path(r'X:\store.sqlite3')
    assert cfg.ded_profile == Path(r'X:\profile')
    assert cfg.state_file == Path(r'X:\state.json')
    assert cfg.refresh_ttl_hours == 12.5  # noqa: PLR2004 -- the env value above
    assert cfg.region == 'us-east-1'
    assert cfg.start_url == 'https://other.awsapps.com/start/'
    assert cfg.scopes == ['a:b', 'c:d', 'e:f']
    assert cfg.profile_arn == 'arn:aws:codewhisperer:eu-central-1:1:profile/Z'


def test_parse_scopes_splits_on_commas_and_whitespace() -> None:
    assert parse_scopes('a:b, c:d  e:f') == ['a:b', 'c:d', 'e:f']
    assert parse_scopes('') == []
    assert parse_scopes('  solo:scope ') == ['solo:scope']


def test_from_env_reads_process_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv('KIRO_REGION', 'eu-west-1')
    assert Config.from_env().region == 'eu-west-1'
