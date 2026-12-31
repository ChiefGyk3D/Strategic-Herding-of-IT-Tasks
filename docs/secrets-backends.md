# Optional AI provider secret references

## Lease broker overflow

The [overflow runner](overflow.md) supports the `env` adapter. Put only an
environment variable name in `secret_key` under the broker's provider table.
Inject the value into the dedicated broker's environment through your
approved delivery service. Keep it out of the client and grant the broker
only the provider keys it needs. Unsupported adapters fail closed.

The broker reads that variable after a successful lease debit and uses the
value as an in-process HTTPS bearer credential. Signer child processes
receive a separate environment with only `LC_ALL=C`. The runner withholds
credential echoes and reports fixed errors. Do not enable request tracing
or environment dumps.

## Project references

The project configuration stores references only. Configure a separate `[secrets.PROVIDER]` table for each optional provider. Provider names are lowercase slugs; backend names are `doppler`, `cyberark`, `azure-key-vault`, `gcp-secret-manager`, `aws-secrets-manager`, or `hashicorp-vault`. The reference is an operator-assigned identifier beginning `ref/`, followed by ASCII letters, digits, `.`, `_`, `-`, or `/`. It is metadata, not a CLI argument or a secret value. Map it to the actual backend path in your external secret delivery setup. Do not put secret values in configuration. Validation rejects unsafe characters, common credential prefixes and oversized components, but cannot identify every possible secret literal; review references before saving them. `shit check` prints these identifiers, so they must not themselves be confidential. With no table, `shit check` prints no secrets line.

```toml
[secrets.example-ai]
backend = "doppler"
reference = "ref/example-ai/api-key"
project = "example-product"
config = "dev"
```

Doppler project and config are lowercase slugs. Use a dev config before prd; promote separately when appropriate. Other backends accept only `backend` and `reference`.

Never place secret values in argv, the repository, logs, or CI variables. Do not enable shell tracing or print helper output. Use restricted temporary files outside the repository when needed, arrange for the consuming tool to read them, and remove them after use. The commands below run outside SHIT; placeholders represent identifiers, not values. Confirm your provider supports the chosen environment variable or file input. Redirect output only to a securely created private file; do not display it.

## Doppler

[CLI guide](https://docs.doppler.com/docs/cli), checked 2026-12-03: inject the selected project's config into the child environment:

```sh
doppler run --project PROJECT --config dev -- COMMAND
```

Map `ref/example-ai/api-key` to the environment variable expected by the provider in that Doppler config. The config fields document the intended selection; SHIT does not run or check the command.

## CyberArk

**UNVERIFIED template:** select the CyberArk product and installed CLI, then confirm its command name, authentication method, secret identifier syntax, and safe environment or private-file output mechanism in that product's vendor documentation. Use that verified helper outside SHIT; no flags are assumed here.

## Azure Key Vault

[Azure CLI reference](https://learn.microsoft.com/en-us/cli/azure/keyvault/secret?view=azure-cli-lts), checked 2026-12-03: `az keyvault secret show --vault-name VAULT --name NAME` retrieves a secret. **UNVERIFIED:** confirm the installed CLI's value-only output selection and safe private-file delivery before use; the documented default output contains the secret and must not go to a terminal or log.

## GCP Secret Manager

[Google Cloud documentation](https://docs.cloud.google.com/secret-manager/docs/access-secret-version), checked 2026-12-03:

```sh
gcloud secrets versions access VERSION --secret=NAME --out-file=PRIVATE_FILE
```

Use a securely prepared private destination and remove it after the consuming tool finishes.

## AWS Secrets Manager

[AWS CLI reference](https://docs.aws.amazon.com/cli/latest/reference/secretsmanager/get-secret-value.html), checked 2026-12-03: `aws secretsmanager get-secret-value --secret-id NAME` retrieves a secret. **UNVERIFIED:** confirm value-only output and secure private-file delivery for your secret type and installed CLI before use; default output contains the secret and must not go to a terminal or log.

## HashiCorp Vault

[Vault KV reference](https://developer.hashicorp.com/vault/docs/commands/kv/get), checked 2026-12-03: `vault kv get -mount=MOUNT -field=FIELD PATH` emits the field value. Redirect it directly to a securely prepared private file, not a terminal or log, and remove the file after use. Confirm the consuming tool's file format and input mechanism.
