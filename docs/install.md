# Install without administrator rights

This guide uses a directory under your home folder for the command. It does not require a system-wide installation. These instructions are not yet tested on a clean machine. Follow your organization's software and network policies.

## Prerequisites

1. Obtain an approved Python 3.11 or later through your organization's software catalog or IT team. Ask for a user-space installation under your home folder if one is available. Availability and installation of an approved Python are not yet tested on a clean machine.
2. Check the interpreter with `python3 --version`. If your approved interpreter has another path, use that path in place of `python3` below. This ensures the virtual environment uses the approved interpreter.
3. Choose an approved `pipx` installation or Python's `venv` module with pip. Check with `pipx --version` or `python3 -m venv --help`. Availability of pip and either tool on managed computers is not yet tested on a clean machine.
4. The Git URL instructions need Git and access to the repository and build requirements. Installation may need network access and is not yet tested on a clean machine. An approved local checkout or wheel can be used instead, subject to your organization's distribution policy.

The package declares Python 3.11 or later and no runtime dependencies. Its build requires setuptools. The `shit` entry point is installed with the package.

## Install with a virtual environment

1. Create a separate environment in your home folder so its packages do not change the system Python:

   ```sh
   python3 -m venv "$HOME/shit-venv"
   ```

2. Install the package into that environment:

   ```sh
   "$HOME/shit-venv/bin/python" -m pip install 'git+https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks'
   ```

3. Add its command directory to the current shell's PATH, then check the command:

   ```sh
   export PATH="$HOME/shit-venv/bin:$PATH"
   shit --version
   shit --help
   ```

   To make PATH persistent, add the export line to the startup file for your shell, if your organization's policy permits it. The startup file and persistence are not yet tested on a clean machine. You can instead call `"$HOME/shit-venv/bin/shit"` directly.

## Install with pipx

1. Check your approved pipx configuration puts its environments and executable directory under your home folder. pipx paths and managed-machine configuration are not yet tested on a clean machine.
2. Install and check the command:

   ```sh
   pipx install 'git+https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks'
   shit --version
   shit --help
   ```

3. If `shit` is not found, add the executable directory reported by your pipx configuration to PATH in your shell startup file. This is not yet tested on a clean machine. Keeping pipx's directories in your home folder avoids a system-wide change.

## Update

Use the same method you installed with. These update commands are not yet tested on a clean machine and may need network access.

- Virtual environment:

  ```sh
  "$HOME/shit-venv/bin/python" -m pip install --upgrade 'git+https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks'
  ```

- pipx:

  ```sh
  pipx upgrade 'shit-''tasks'
  ```

Check `shit --version` afterward. A version check alone does not establish which source revision was installed.

## Uninstall and retained data

1. Remove the installation using its original method. These commands are not yet tested on a clean machine.

   - Virtual environment: `rm -r "$HOME/shit-venv"` removes that entire environment. Check the path and any other packages in it first.
   - pipx: `pipx uninstall 'shit-''tasks'` removes the pipx installation.

2. Remove any PATH line you added if you no longer need it.
3. Project data remains. `shit init` creates `.shit/` at the Git repository root, including a SQLite store, lock and tasks directory. Exported assets also remain at the destination you chose. Review those files separately before deleting them; uninstalling the package does not remove project data.

## Windows and WSL2

Use an organization-approved WSL2 environment and follow the Linux steps inside it, with an approved Python and home directory. WSL2 availability, setup, and these steps are not yet tested on a clean machine. WSL2 setup may require IT assistance; do not assume you can enable it without administrator rights.

## What SHIT writes and network use

- Installation writes the package and `shit` entry point into the chosen environment. Builds copy packaged role, pack, prompt and template assets into the package.
- `shit init` creates project-local `.shit/` state. Other commands can update that state; `shit check` reads it. See [init.md](init.md) and [audit-export.md](audit-export.md).
- `shit assets export` copies selected assets to the destination you supply and refuses to overwrite existing files. See [assets.md](assets.md).
- Task commands work without a network. The `threads` workflow can use the GitHub CLI, and assistant or model integrations may use a network when configured. See [threads.md](threads.md) and [commands.md](commands.md). Do not assume every optional workflow is offline.
