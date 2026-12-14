# Scripts: migration, backup, restore, SBOM and stylesheet

| Script | What it does |
|---|---|
| `db-migrate.sh <number>` | Lists the migrations from that number on, and asks you to type `MIGRATE`. Then it stops the application, backs up the database, and applies the migrations in order. It stops at the first error and leaves the application stopped. `--yes` skips the question. The number must be 18 or more. |
| `backup.sh` | Backs up the database, the report files and, if you choose, the secrets. |
| `restore.sh` | Lists backups, proves that one restores (including the audit chain check below), restores it into the live system, or recovers the secrets. |
| `rotate-db-key.sh` | Changes `DB_ENCRYPTION_KEY` by re-encrypting the stored values. See the [Production Deployment Guide](../docs/guides/production-deployment-guide.md#changing-the-secrets). |
| `app-account.sql` | Creates the restricted database account for production. See the same guide, Step 4b. |
| `rls-off.sql` | Switches off row-level security (`db/47`) if it causes trouble. Run as the owner. See the guide, [Organisation separation](../docs/guides/production-deployment-guide.md#organisation-separation). |
| `verify-audit-chain.sh` | Recomputes the audit ledger's hash chain and says whether it is intact. Read-only. `--show N` walks through the first N rows step by step. `--container <name>` checks another database container. The check itself is `audit-chain-check.sql`. |
| `sbom.sh` | Lists what the application and database images contain, and their known vulnerabilities. Changes nothing. See [SBOM and vulnerability report](#sbom-and-vulnerability-report). |
| `build-css.sh` | Rebuilds the pages' stylesheet. See [Stylesheet and copied libraries](#stylesheet-and-copied-libraries). |
| `db-common.sh` | Used by `db-migrate.sh`, `backup.sh` and `restore.sh`. Not run directly. |

`db-migrate.sh` and `restore.sh --live` take a safety backup first. It goes to `LOCAL_BACKUP_DIR` as `<database>_before_*.sql.gz`. It holds the database only, and is not encrypted. Keep it private, and delete it when you no longer need it.

To upgrade a source checkout to the personas release:

```bash
./scripts/db-migrate.sh 29
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build jetty_app
```

## SBOM and vulnerability report

Run it from time to time, and before a release, to decide whether to upgrade anything.

```bash
mvn clean package
./scripts/sbom.sh                   # this checkout
./scripts/sbom.sh --pull            # the same, on the newest base and database images
./scripts/sbom.sh --image <name>    # an image you already have
```

The reports go to `sbom-reports/<date>/`, which git ignores.

| File | Contents |
|---|---|
| `summary.txt` | High and critical findings by package, with the versions that fix them |
| `app.cdx.json` | CycloneDX SBOM of the application image |
| `database.cdx.json` | CycloneDX SBOM of the database image |

It needs Docker and internet access. It uses [Trivy](https://github.com/aquasecurity/trivy), pinned by digest in the script. Set `SEVERITY=CRITICAL,HIGH,MEDIUM` to see more.

It does not cover the files in `web/vendor/`, or the Jetty and Java of an install without Docker.

## Stylesheet and copied libraries

Pages load no scripts or styles from other sites. What they need is in `web/vendor/`: the Tailwind stylesheet, qrcodejs and SheetJS `xlsx`.

After adding or changing class names in a page, rebuild the stylesheet and commit it. A new class has no effect until you do.

```bash
./scripts/build-css.sh
./scripts/build-css.sh --check      # before a release
```

`--check` also compares the files in `web/vendor/` with `web/vendor/SHA256SUMS`. It needs Node.js.

To upgrade a copied library, put the new file in `web/vendor/`, compare it with the publisher's hash, update the pages that load it and `NOTICE`, then run `build-css.sh`. `sbom.sh` does not check these files for vulnerabilities, so check them yourself.

## Backup and restore

For a step-by-step walk-through, see the [Backup and Restore Guide](../docs/guides/backup-and-restore-guide.md).

These scripts are for a Docker install. Nothing here runs by itself. Run them yourself, or from your own cron or systemd.

### What gets backed up

| Item | File | Notes |
|---|---|---|
| Database | `tsi_dpdp_cms_<ts>.sql.gz` | Plain SQL from `pg_dump --clean --if-exists`. The gzip file is tested before it is kept. It includes the audit ledger. |
| Reports volume | `tsi_dpdp_cms_exports_<ts>.tar.gz` | Generated reports and evidence exports. On by default. |
| Secrets (optional) | `tsi_dpdp_cms_secrets_<ts>.tar.gz.enc` | `.env` and the signing keystore, AES-256 encrypted. Off by default. |

Without `DB_ENCRYPTION_KEY` (in `.env`), the encrypted personal data in the database cannot be read. Without the keystore, certificates signed earlier cannot be checked again. Back them up, but never keep the passphrase with the backups.

### Setup

```bash
cp scripts/backup.env.example scripts/backup.env    # gitignored
```

| Variable | Default | Description |
|---|---|---|
| `DB_CONTAINER` | `tsi_dpdp_cms_db` | The Postgres container |
| `POSTGRES_DB` / `POSTGRES_USER` | `tsi_cms` / `tsi_admin` | Must match your install |
| `LOCAL_BACKUP_DIR` | `~/tsi-dpdp-cms-backups` | Where backups are made first |
| `BACKUP_DEST_DIR` | `LOCAL_BACKUP_DIR` | Where copies go (a NAS, an external drive). It must exist. If unset, nothing leaves this machine, and the script warns. |
| `RETENTION_DAYS` | `14` | Applies to both folders |
| `INCLUDE_EXPORTS` / `EXPORTS_VOLUME` | `true` / `tsi-dpdp-cms_tsi_reports_data` | The reports volume (`<compose project>_tsi_reports_data`) |
| `INCLUDE_SECRETS` | `false` | Adds the encrypted secrets bundle |
| `BACKUP_PASSPHRASE_FILE` or `BACKUP_PASSPHRASE` | | Required when `INCLUDE_SECRETS=true`. The script will not write secrets unencrypted. |
| `ENV_FILE` | `../.env` | The `.env` to include |
| `KEYSTORE_FILE` | unset | The path on the host of the file mounted at `TSI_KEYSTORE_PATH`. If unset, the keystore is not backed up, and the script warns. |

### Run

```bash
./scripts/backup.sh
```

It exits with an error if the destination is missing (for example, a share not mounted), the database container is down, or the passphrase is missing. To run it daily at 2 AM:

```
0 2 * * * /path/to/tsi-dpdp-cms/scripts/backup.sh >> /path/to/backup.log 2>&1
```

### Restore

The script finds `DB_ENCRYPTION_KEY` by itself. It looks in the environment, then in `.env` in the repo root, then in the running app container. `pg_dump` does not carry the database setting `app.enc_key`, so `restore.sh` sets it again from this key.

#### Check (the default, safe)

This restores into a throwaway Postgres container and sets the key. It prints the number of tables and the row counts of `fiduciaries`, `data_principal`, `consent_policies`, `consent_records`, `audit_logs`, `breach_incidents`, `ropa_entries` and `webhook_deliveries`. It confirms that `app.enc_key` is set, then throws the container away. The live system is never touched.

```bash
./scripts/restore.sh /path/to/tsi_dpdp_cms_20261028_020000.sql.gz
```

The matching `..._exports_<ts>.tar.gz` next to the dump is picked up by itself.

#### Live restore (destructive)

After you type `RESTORE`, the script:

1. stops the application;
2. backs up the current state;
3. replaces the database contents with the backup, in one transaction. Tables added since the backup are removed. If anything fails, nothing changes;
4. moves the reports volume's current contents to `.pre-restore-<ts>` inside the volume. They are not deleted.

The application is left stopped. Start the version that matches the backup.

```bash
./scripts/restore.sh /path/to/tsi_dpdp_cms_<ts>.sql.gz --live
docker compose start jetty_app      # if the backup matches the deployed version
```

#### Recover the secrets

This decrypts into a folder you choose. It never overwrites anything live.

```bash
BACKUP_PASSPHRASE_FILE=/path/to/passphrase ./scripts/restore.sh --extract-secrets tsi_dpdp_cms_secrets_<ts>.tar.gz.enc /safe/dir
```
