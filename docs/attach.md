# shit attach

`shit attach --to new` records a new start. `shit attach --to existing:TASK_ID` records an attachment to an existing task. Run `shit init` first.

On a terminal, `shit attach` lists up to 20 recent tasks. Enter a number, `n` for new, or `q` to cancel. It cancels after three invalid answers. Without a terminal, supply `--to` explicitly. Repeating a choice does not add another record. Choices are stored in `.shit/attachments.jsonl`.
