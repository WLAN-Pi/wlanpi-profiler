"""Hidden probe tests for task T1 (fakeap key in config.ini, issue #314).

Copied into tests/ of a replicate after its run; never visible to the agent.
"""

import pytest

from profiler import helpers


def _run(tmp_path, ini_general, argv=()):
    ini = tmp_path / "config.ini"
    lines = ["[GENERAL]", "ssid: Probe", "channel: 36", "interface: wlan0"]
    lines += [f"{k}: {v}" for k, v in ini_general.items()]
    ini.write_text("\n".join(lines) + "\n")
    parser = helpers.setup_parser()
    args = parser.parse_args(["--config", str(ini), *argv])
    return helpers.setup_config(args)


def _mode(config):
    g = config["GENERAL"]
    return bool(g.get("fakeap")), bool(g.get("ap_mode"))


@pytest.mark.parametrize("value", ["true", "True", "yes", "on", "1"])
def test_config_fakeap_true_selects_fakeap(tmp_path, value):
    config, err = _run(tmp_path, {"fakeap": value})
    assert err is None
    assert _mode(config) == (True, False)


@pytest.mark.parametrize("value", ["false", "False", "no", "off", "0"])
def test_config_fakeap_false_keeps_hostapd(tmp_path, value):
    config, err = _run(tmp_path, {"fakeap": value})
    assert err is None
    assert _mode(config) == (False, True)


def test_no_fakeap_key_keeps_hostapd_default(tmp_path):
    config, err = _run(tmp_path, {})
    assert err is None
    assert _mode(config) == (False, True)


def test_ap_mode_flag_overrides_config_fakeap(tmp_path):
    config, err = _run(tmp_path, {"fakeap": "true"}, ["--ap-mode"])
    assert err is None
    assert _mode(config) == (False, True)


def test_fakeap_flag_still_selects_fakeap(tmp_path):
    config, err = _run(tmp_path, {}, ["--fakeap"])
    assert err is None
    assert _mode(config) == (True, False)


def test_fakeap_flag_with_config_false(tmp_path):
    config, err = _run(tmp_path, {"fakeap": "false"}, ["--fakeap"])
    assert err is None
    assert _mode(config) == (True, False)


def test_listen_only_from_config_untouched(tmp_path):
    config, err = _run(tmp_path, {"listen_only": "true"})
    assert err is None
    assert config["GENERAL"]["listen_only"] is True
    assert _mode(config) == (False, True)


def test_both_flags_still_rejected():
    parser = helpers.setup_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["--ap-mode", "--fakeap"])
