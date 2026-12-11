# Key management

Who holds which secret, what it protects, and what happens if it is lost or leaked. Fill in the Owner column for your deployment. A secret nobody owns is a secret nobody backs up.

## 1. Principal IDs and what protects them

Send opaque principal IDs, such as a customer number or a UUID, not email addresses or phone numbers. See the [system integration guide](../guides/system-integration-guide.md#choosing-the-principal-id).

- Put the kind of principal in front (`c-1234`, `e-2345`), so IDs from different systems cannot clash.
- Use a prefix that reveals nothing sensitive.

An opaque ID identifies nobody by itself. But it is still personal data, because you can link it to a person. So the CMS relies on your deployment to protect it, on disk and on the network.

Principal IDs are stored as plain text in the database and the audit log. The CMS does not encrypt them in those columns. By decision, it relies on opaque IDs instead, as above. See [Choosing the principal ID](../guides/system-integration-guide.md#choosing-the-principal-id).

## 2. Application secrets

| Secret | Layer | What it protects | If lost | If leaked | Rotation | Owner |
|---|---|---|---|---|---|---|
| `DB_ENCRYPTION_KEY` (also stored in the database as `app.enc_key`) | Application, some columns only | Values encrypted with pgcrypto: operator, fiduciary and app contact details, operator MFA secrets, webhook secrets, nominee names and contacts | Those values can never be read again. Backups cannot be restored usefully. | A copy of the database can be decrypted. | Not possible today. Changing it makes existing encrypted data unreadable. It would need a re-encrypt migration. | |
| `TSI_LOOKUP_SALT` | Application | Fixed hashes: the IP address stored with each consent record, the audit lookup used for evidence certificates, and the account key in recovery rate limits | Stored hashes (consent IP addresses) no longer match, and certificate lookups of old audit rows stop matching. | Stored IP hashes become easier to guess, because there are few possible addresses. | Not possible today, for the same reason. | |
| `JWT_SECRET` | Application | Login and session tokens | Everyone is logged out. No data is lost. | Anyone can forge a login. Rotate at once. | Safe at any time. Everyone logs in again. | |
| `TSI_KEYSTORE_PASS` and the keystore file (`TSI_KEYSTORE_PATH`) | Application | The signature on evidence certificates | New certificates cannot be signed. Old ones cannot be checked. | Certificates can be forged. | Issue a new key and record the date. Certificates signed earlier stay valid under the old key. | |
| `TSI_BOOTSTRAP_TOKEN` | Application | First-time admin setup | Setup cannot be repeated. | A stranger could create the first admin, if setup is still open. | Replace after setup. | |
| `POSTGRES_PASSWD` | Database | Access to all data | The application cannot connect. | Full access to the data. | Change it in the database and in `.env` together. | |

`DB_ENCRYPTION_KEY` is not a disk encryption key. It protects only the columns listed above. Anyone with administrator access to the live database can read it, because it is the database setting `app.enc_key`. So it guards against a stolen dump or a read-only user, not against a database administrator.

## 3. Rules for storing secrets

* Real values live in the environment or a secrets manager. Never in the repository, logs, tickets or chat. In the repo, `.env` and `production.env` hold placeholders only.
* Use different values in every environment.
* In production, the application refuses to start on a placeholder or a short `JWT_SECRET`. It warns on a short `DB_ENCRYPTION_KEY` or `TSI_LOOKUP_SALT` (`util/SecretGuard`).
* Keep the backup of the secrets apart from the backup of the database. A backup that holds both the data and its key defeats the encryption. Keep an encrypted copy of `.env` and the keystore in a password manager or vault.
* Once a year, restore a backup into a scratch database using only the stored secrets. This proves they work.

## 4. Infrastructure controls (required, outside the repository)

The CMS does not enforce these. Each needs a named owner and evidence.

| Control | What it means | Owner | Confirmed by / date | Evidence |
|---|---|---|---|---|
| Disk or volume encryption | The database server's disk, replicas and snapshots are encrypted (LUKS, or the cloud's disk encryption). | | | |
| Encrypted backups | Backup files and off-server copies are encrypted. | | | |
| TLS to the CMS | The application is reached over HTTPS only. | | | |
| TLS to the database | The application insists on it in production (`sslmode=require`) and refuses a database without SSL. | | | |
| Restricted database access | Only the application and named administrators can connect. The database port is not public. | | | |
| Restore rehearsal | A backup is restored to a scratch database and checked (`scripts/restore.sh`). | | | |

The [production deployment guide](../guides/production-deployment-guide.md) shows how to set up each one.

## 5. If you think a secret has leaked

* `JWT_SECRET`: rotate it and restart. All sessions end. Review the audit log for the period.
* `DB_ENCRYPTION_KEY`, or a copy of the database: treat the encrypted contact details and webhook secrets as exposed. Rotate webhook secrets and operator MFA enrolments. Decide whether a personal data breach must be reported (use the Breach module).
* Keystore: stop issuing certificates, replace the key, and note the date.
* `POSTGRES_PASSWD`: change it at once and review the database access logs.

## 6. Losing `DB_ENCRYPTION_KEY`

The encrypted columns become unreadable, and a restored database cannot decrypt them. Principal IDs, consent records and the audit log are not encrypted with this key, so the consent evidence itself survives. But operator logins, webhook settings and nominee details would have to be created again. Keep the key backed up as described above.
