# Advisory dispatch pace guard

`shit pace-guard` reads one JSON object from stdin with a `task_class` field using the classes in [routing.md](routing.md). Configure it as a tool-call hook in your tool. It always exits 0 and emits a fixed warning only for an eligible class at or above the shift threshold. It does not route or block work. Security and design-and-judgment classes and missing or unrecognized classes never warn.

Enable `[pace_guard]` in `config.toml`; it is off by default. Set `pace_file` to a file under `.shit/`. Your own tooling maintains this file: SHIT never runs commands. The JSON object contains numeric `used_percent`, `elapsed_percent`, and `updated_at` (Unix seconds). Pace is used divided by effective elapsed, where effective elapsed is the larger of `elapsed_percent` and `min_elapsed_percent` (default 14.2857, about one day of a seven-day window, range 0 to 100). This damps false spikes right after a window reset; set it to 0 for the raw ratio, in which case elapsed must be positive. `min_used_percent` (default 0, range 0 to 100) reports pace 0.0 while used is below it. Negative values or percentages above 100 are unknown. The file must be owned by the current user, regular, no larger than 1024 bytes, and no path component may be a symlink. Invalid, missing, future-dated, or stale data produces unknown pace and no warning. `max_age_seconds` defaults to 1800. See [configuration](config.md).

For example, a cron entry can invoke your own script to refresh the file:

```cron
# Replace the placeholder paths with your own.
# The script must write the JSON object described above.
*/5 * * * * /path/to/your-update-script /path/to/project/.shit/pace.json
```
