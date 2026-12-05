Fix this bug in the repository in the current directory.

fakeap: true in config.ini is ignored; only --fakeap selects fakeAP

`docs/user/CONFIGURATION.md` documents a `fakeap` key for `config.ini`, but
setting `fakeap: true` does nothing: the profiler still starts in hostapd mode.
Only the `--fakeap` CLI flag selects fakeAP.

`setup_config()` in `profiler/helpers.py` overwrites both keys from the CLI
flag alone:

    if args.fakeap:
        config["GENERAL"]["fakeap"] = True
        config["GENERAL"]["ap_mode"] = False
    else:
        config["GENERAL"]["ap_mode"] = True
        config["GENERAL"]["fakeap"] = False

`listen_only` a few lines above only overrides the config value when the flag
is set, which is the pattern `fakeap` should follow. The shipped
`etc/wlanpi-profiler/config.ini` has no `fakeap` line, so default installs are
not affected; users who followed the docs are.

Fix direction: keep a `fakeap: true` from config.ini unless `--ap-mode` is
given, and derive `ap_mode` from it.
