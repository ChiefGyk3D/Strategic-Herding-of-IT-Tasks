# Advisory dispatch pace guard

`shit pace-guard` reads one JSON object from stdin with a `task_class` field using the classes in [routing.md](routing.md). Configure it as a tool-call hook in your tool. It always exits 0 and emits a fixed warning only for an eligible class at or above the shift threshold. It does not route or block work. Security and design-and-judgment classes and missing or unrecognized classes never warn.

Enable `[pace_guard]` in `config.toml`; it is off by default. Set either `pace_file` to a file under `.shit/` or `pace_command` to an executable and arguments. The source supplies a single non-negative finite number, in the same units as the configured thresholds. The command runs without a shell, with a five-second timeout. An absent or invalid source yields unknown pace and no warning. See [configuration](config.md) for defaults and keys.

Each enabled decision appends timestamp, mode, class and warned to the configured log under `.shit/`, created with mode 0600. Brief text is never logged. Input, configuration, source, and log errors allow the call without a warning. State paths do not follow symlinks. The project store must already exist.
