# Production Deployment Guide

Document version: 1.3
Audience: whoever takes a TSI DPDP CMS install from evaluation to production.

---

## What this guide gets you

The Docker and Binary steps in the main [README](../../README.md) get the system running for evaluation. A production instance holds real personal data (names, contact details, consent records and the audit ledger that proves compliance), so this guide walks you through the settings that make it safe to point real users at.

Follow the steps in order, and do the checkpoint at the end of each one before you move on. Each checkpoint tells you what you should see. Pick the section that matches how you installed the system:

- [Docker](#docker): the standard install.
- [Binary](#binary): Jetty running directly on the server.

It takes about an hour the first time. Afterwards it is a checklist you can reuse.

## Before you start

You need three things in place first. All of them happen outside this project:

1. An encrypted disk. If a disk is ever lost, stolen or sold, encryption is what keeps the data on it unreadable. Turn it on when you create the server:
   - Your own server: enable LUKS (the Linux installer has a checkbox, e.g. "Encrypt the new Ubuntu installation").
   - A cloud server: tick the managed disk encryption option when creating it (AWS EBS encryption, Azure Disk Encryption, GCP CMEK).

   This covers the database, the reports and the signing keystore, because they all live on that disk. It is in addition to the database encryption you set up in Step 1.
2. HTTPS in front of the application. In production the console's login cookie is marked secure, so logins only work over `https://`. Put a reverse proxy (for example nginx or Caddy) with a certificate in front of port 8080. Setting that up is outside this guide.
3. A server that only you can reach. Open only the ports your users need (normally 443). The database port must not be open to the internet; Step 3 makes sure of that.

---

## Docker

### First, decide where your database runs

| | Where PostgreSQL runs | Typical use |
|---|---|---|
| Database in Docker | In a container started by this project's `docker-compose.yml`, on the same server as the app. | The standard install. |
| Database on a different server | On another machine you manage, or a managed service (AWS RDS, Azure Database, Cloud SQL). | You already have a database server, or want the data off the application server. |

Some parts of the steps apply to only one of the two. They are labelled Database in Docker or Database on a different server. Do the one that matches you and skip the other. Anything without a label applies to both.

### Step 1: Create your `.env` and set real secrets

The shipped `docker-compose.yml` has placeholder passwords (like `secure_dev_password`) so evaluation works out of the box. They are published in this public repo, so they must never be used in production.

1. Create the file and make it private:

   ```bash
   cp .example .env
   chmod 600 .env
   ```

2. Generate a random value for each secret. Run this once per secret and copy each result:

   ```bash
   openssl rand -hex 32
   ```

3. Open `.env` in an editor and set these:

   | Setting | What to put |
   |---|---|
   | `POSTGRES_PASSWD` | A strong password. With a database on a different server, use the password of the database user you create in Step 2. |
   | `APP_DB_PASSWD` | Another strong password, for the account the application connects with (Step 4b). |
   | `JWT_SECRET` | A random value |
   | `DB_ENCRYPTION_KEY` | A random value. Do not just edit it later: change it only as in [Changing the secrets](#changing-the-secrets). |
   | `TSI_LOOKUP_SALT` | A random value |
   | `TSI_BOOTSTRAP_TOKEN` | A random value. You use it once, in Step 6. |
   | `TSI_KEYSTORE_PASS` | A strong password (not `changeit`). Used in Step 2. |
   | `TSI_KEYSTORE_PATH` | `/etc/tsi/keystore.p12` |
   | `TSI_KEYSTORE_ALIAS` | `tsi_fiduciary` |
   | `ALLOWED_ORIGINS` | Your public address, e.g. `https://consent.example.com` |
   | `DB_PORT_MAP` | Database in Docker only. `127.0.0.1:5432:5432` (add this line: it keeps the database off the network) |
   | `DB_HOST` | Database on a different server only. Its address, e.g. `10.0.1.20` (add this line) |
   | `TSI_DPDP_CMS_ENV` | `production` (the example file says `local`) |

   `TSI_DPDP_CMS_ENV=production` switches on the production safeguards. The Rights Portal stops accepting the demo `DUMMY_OTP` login, and evidence certificates are signed with your own keystore instead of a throwaway key. It also makes the application insist on an SSL database connection, which is Step 2.

4. Save a copy of `.env` somewhere safe now, such as a password manager or an encrypted vault. Without `DB_ENCRYPTION_KEY`, your backups cannot be read.

> Checkpoint: run `grep -c "<" .env`. It should print `0`, meaning no `<placeholder>` values are left. Also confirm `TSI_DPDP_CMS_ENV=production` is in the file.

### Step 2: Create the keystore and prepare the database

The signing keystore is needed in both cases. After it, follow only the part for your database. Files created here stay on the server and are never committed to Git.

#### 2a. The signing keystore (everyone)

It signs the evidence certificates. Without it, certificates cannot be verified later.

```bash
mkdir -p keystore
keytool -genkeypair -alias tsi_fiduciary -keyalg RSA -keysize 3072 \
  -sigalg SHA256withRSA -dname "CN=Your Organisation Name" \
  -storetype PKCS12 -keystore keystore/keystore.p12 \
  -validity 3650
```

When `keytool` asks for a password, enter the same value you set for `TSI_KEYSTORE_PASS`. (If `keytool` is not installed, install a Java runtime, or run the command inside any Java container.) The alias `tsi_fiduciary` must match `TSI_KEYSTORE_ALIAS`.

Give the keystore to the `jetty` user in the app image (use `sudo`, or the `docker run` form shown in 2b if you have no `sudo`):

```bash
sudo chown 999:999 keystore/keystore.p12
chmod 600 keystore/keystore.p12
```

#### 2b. Database in Docker: create the database certificate

The application connects to the database over SSL in production, and the bundled Postgres has SSL turned off by default. This creates a certificate for it. A self-signed one is fine here, because the connection is inside Docker's private network.

```bash
mkdir -p certs
openssl req -new -x509 -days 3650 -nodes -subj "/CN=postgres_db" \
  -keyout certs/server.key -out certs/server.crt
```

Now give the right owners, so the containers can read the files:

```bash
sudo chown 70:70 certs/server.key certs/server.crt       # the 'postgres' user in the database image
chmod 600 certs/server.key
```

No `sudo` on this machine? This does the same thing through Docker:

```bash
docker run --rm -v "$PWD/certs:/certs" postgres:15-alpine sh -c 'chown 70:70 /certs/* && chmod 600 /certs/server.key'
docker run --rm -v "$PWD/keystore:/ks" alpine sh -c 'chown 999:999 /ks/keystore.p12 && chmod 600 /ks/keystore.p12'
```

> Checkpoint: `ls -ln certs keystore` shows `70` as the owner of the two certs files and `999` as the owner of `keystore.p12`.

#### 2c. Database on a different server: prepare it and load the schema

Skip 2b: you do not need a database certificate.

Prepare the database server

- Postgres 13 or later, with SSL on. The application connects with `sslmode=require` in production and refuses a database without SSL. It encrypts the connection but does not check the certificate's issuer, so a self-signed certificate is fine. A managed service normally has SSL on already.
- Create the database and a user that owns it (run as a Postgres admin). Use the same names and password as `POSTGRES_USER`, `POSTGRES_DB` and `POSTGRES_PASSWD` in your `.env`:

  ```sql
  CREATE USER tsi_admin WITH PASSWORD '<POSTGRES_PASSWD from .env>';
  CREATE DATABASE tsi_cms OWNER tsi_admin;
  ALTER DATABASE tsi_cms SET app.enc_key = '<DB_ENCRYPTION_KEY from .env>';
  ```

  The last line stores the encryption key as a database setting. It is what `db/03z_enc_key.sh` does for the database in Docker. It must be run by a Postgres admin: the database owner is refused (`permission denied to set parameter "app.enc_key"`). Use the exact `DB_ENCRYPTION_KEY` value from your `.env`, and never change it later.
- Allow only the application server. In `postgresql.conf` set `listen_addresses` to the server's private address, and in `pg_hba.conf` add these lines (the address is the application server's):

  ```
  hostssl  tsi_cms  tsi_admin  10.0.1.15/32  scram-sha-256
  hostssl  tsi_cms  tsi_app    10.0.1.15/32  scram-sha-256
  ```

  Then reload Postgres. On a managed service, do the same with its security group or firewall rule. Keep the server on a private subnet with no public IP, and never open port 5432 to the internet.

Load the schema (once)

The database in Docker loads the `db/` scripts by itself on first start. A separate database does not, so load them from the application server (as the `tsi_admin` user, after the admin step above). Run this from the project folder (replace `<db-host>`):

```bash
set -a; source .env; set +a
export PGPASSWORD="$POSTGRES_PASSWD" PGSSLMODE=require
PSQL="psql -h <db-host> -U $POSTGRES_USER -d $POSTGRES_DB -v ON_ERROR_STOP=1"

for f in db/*.sql; do echo "== $f"; $PSQL -f "$f"; done
```

The scripts create the `pgcrypto` and `uuid-ossp` extensions. If your managed service does not let the database owner create them, ask an admin to run `CREATE EXTENSION pgcrypto; CREATE EXTENSION "uuid-ossp";` first.

> Checkpoint: the loop ends without an `ERROR`, and a new `psql` connection as `tsi_admin` prints your key for `SHOW app.enc_key;`. Run the loop only once: if it fails halfway, fix the cause and get help before re-running it on a half-loaded database.

### Step 3: Create the override file

You do not edit the shipped `docker-compose.yml`. Instead, create a file next to it called `docker-compose.override.yml`. Docker Compose merges it in automatically. Use the file for your database.

Database in Docker:

```yaml
# docker-compose.override.yml
services:
  jetty_app:
    user: "999:999"            # run the app as the low-privilege 'jetty' user, not root
    volumes:
      - ./keystore:/etc/tsi:ro # the signing keystore from Step 2a
    environment:
      POSTGRES_USER: tsi_app   # the restricted account from Step 4b
      POSTGRES_PASSWD: ${APP_DB_PASSWD:?set APP_DB_PASSWD in .env}

  postgres_db:
    volumes:
      - ./certs:/certs:ro      # the database certificate from Step 2b
    command: >
      postgres -c ssl=on
      -c ssl_cert_file=/certs/server.crt
      -c ssl_key_file=/certs/server.key
```

Database on a different server:

```yaml
# docker-compose.override.yml
services:
  jetty_app:
    user: "999:999"            # run the app as the low-privilege 'jetty' user, not root
    volumes:
      - ./keystore:/etc/tsi:ro # the signing keystore from Step 2a
    environment:
      POSTGRES_HOST: "jdbc:postgresql://${DB_HOST}:5432"   # DB_HOST from your .env; change the port if yours differs
      POSTGRES_USER: tsi_app   # the restricted account from Step 4b
      POSTGRES_PASSWD: ${APP_DB_PASSWD:?set APP_DB_PASSWD in .env}
    depends_on: !reset []      # do not wait for the bundled database

  postgres_db:
    profiles: ["bundled-db"]   # the bundled database is never started
```

`!reset` needs Docker Compose 2.24 or later (`docker compose version`). On an older version, leave out the `depends_on` line and start the app with `docker compose up -d --no-deps jetty_app` instead of `docker compose up -d` in Step 5.

What each part does:

- `user: "999:999"`: the shipped file runs the app as `root` to work around a file-permission issue. If the app were ever compromised, `root` would give an attacker control of the whole container. This runs it as the unprivileged `jetty` user instead (Step 4 fixes the permission issue properly).
- `POSTGRES_USER` and `POSTGRES_PASSWD`: the app connects with an account that cannot change tables or triggers. `tsi_admin` in your `.env` stays the owner, used for setup and upgrades.
- The keystore mount: makes your keystore visible to the app at `/etc/tsi/keystore.p12`, read-only.
- The Postgres settings (Database in Docker): turn SSL on with your certificate.
- The database port (Database in Docker): already limited to this machine by `DB_PORT_MAP` in Step 1.
- `POSTGRES_HOST` and `profiles` (Database on a different server): point the app at your database and stop the bundled one from starting.

Add the two new folders to `.gitignore` so they are never committed:

```bash
printf '/certs/\n/keystore/\n' >> .gitignore
```

> Checkpoint: `docker compose config > /dev/null && echo OK` prints `OK`. If it prints an error, check the indentation in the override file (use spaces, not tabs).

### Step 4: Fix the reports folder permissions (once)

The reports volume was created for `root`. Give it to the `jetty` user so the app can write to it:

```bash
docker compose run --rm --user root --entrypoint sh jetty_app \
  -c "chown -R 999:999 \$TSI_EXPORT_PATH"
```

This also starts the database container, which is fine.

### Step 4b: Give the application its own database account

The application does not need to own the database. This creates `tsi_app`, which reads and writes data but cannot create, change or drop tables or triggers, and cannot alter the audit log.

It also keeps organisations apart in the database (row-level security, `db/47`). See [Organisation separation](#organisation-separation).

*Database in Docker:*

```bash
set -a; source .env; set +a
docker compose up -d postgres_db
sleep 20    # on first start the schema is loading
docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v app_password="$APP_DB_PASSWD" -v owner="$POSTGRES_USER" < scripts/app-account.sql
```

*Database on a different server:* run it as a Postgres admin.

```bash
set -a; source .env; set +a
psql "host=<db-host> user=<admin> dbname=$POSTGRES_DB sslmode=require" \
  -v app_password="$APP_DB_PASSWD" -v owner="$POSTGRES_USER" -f scripts/app-account.sql
```

A managed service may refuse with `permission denied`. Run `GRANT tsi_admin TO <admin>;` once, then run the script again.

> Checkpoint: the script ends without an `ERROR`.

Already running with `tsi_admin`? Do the same: add `APP_DB_PASSWD` to `.env`, add the two `environment` lines from Step 3, run this script, then `docker compose up -d`. Run the script again after you restore a database by hand. `scripts/restore.sh` does it for you.

### Step 5: Start the system and check it

```bash
docker compose up -d
```

Wait about 30 seconds, then run these checks one by one.

1. The app runs as the `jetty` user, not root:

```bash
docker compose exec jetty_app id
```

> You should see `uid=999(jetty)`, not `uid=0(root)`.

2. The database has SSL on:

*Database in Docker:*

```bash
docker compose exec postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SHOW ssl;"
```

> You should see `on`. (Load your `.env` first with `set -a; source .env; set +a` if `$POSTGRES_USER` is empty.)

*Database on a different server:*

```bash
psql "host=$DB_HOST user=$POSTGRES_USER dbname=$POSTGRES_DB sslmode=require" -c "SHOW ssl;"
```

> You should see `on`.

3. The app started in production mode:

```bash
docker compose logs jetty_app | grep "Service started"
```

> You should see `... Service started in production environment`. If you see `[WARNING]` about the environment, or `local environment`, check `TSI_DPDP_CMS_ENV` in `.env`.

4. The database is not reachable from outside:

*Database in Docker:*

```bash
ss -tlnp | grep 5432
```

> You should see only `127.0.0.1:5432`, never `0.0.0.0:5432`. From another machine, `nc -zv <server-ip> 5432` should fail to connect.

*Database on a different server:* from a machine that is not the application server, `nc -zv <db-host> 5432` should fail to connect.

5. The app reports itself healthy:

```bash
docker compose ps jetty_app
curl -s http://localhost:8080/healthz
```

> After about 90 seconds the status should show `(healthy)`, and `/healthz` should answer `{"status":"ok","database":"ok","scheduler":"ok","daily_jobs":"ok"}`.

`/healthz` needs no login and shows nothing but these four words. Point your uptime monitor at it. It answers 503 when the database does not respond, when the background job scheduler has not run for 15 minutes, or when a daily job (nightly compliance run, audit chain check, nomination sweep, visitor retention) is more than 2 days behind. Docker marks the container `unhealthy` after three failed checks.

The CMS also raises a security alert when failed logins across all users reach `FAILED_LOGIN_ALERT_THRESHOLD` (default 20) within 15 minutes. Wrong passwords and wrong second-factor codes both count. The alert is an audit entry `SECURITY_ALERT`, a log line that starts with `[SECURITY_ALERT]`, and a red banner on the admin dashboard for 24 hours. It is raised at most once every 15 minutes. To be told at once, have your log tool watch for that prefix.

If every request shows an error page, run `docker compose logs jetty_app | tail -30`. The line `The server does not support SSL` means the database does not have SSL on. *Database in Docker:* Step 3's Postgres settings were not applied, so run `docker compose up -d` again and repeat check 2. *Database on a different server:* turn SSL on there (Step 2c). If the log shows `Connection refused`, `timed out` or `no pg_hba.conf entry`, the firewall, `listen_addresses` or the `pg_hba.conf` line is blocking the application server.

### Step 6: Create the admin account

This only works once, and only with the token you set in Step 1.

1. Open `https://<your-address>/console/setup/init.html`.
2. Enter the `TSI_BOOTSTRAP_TOKEN` value as the Setup Token, then create your Super-Admin account.
3. Sign in to the console.
4. Go to Settings and, for every organisation, set the OTP delivery mode to Email OTP or Mobile OTP (the code is delivered by your OTP webhook). In production, an organisation still on `DUMMY_OTP` cannot log its principals in. The Rights Portal is an evaluation tool for implementers, not something to give your data principals: they use your own application, which calls the CMS API with opaque principal IDs.

You can now remove or change `TSI_BOOTSTRAP_TOKEN`. It is only checked until the first admin exists.

> Checkpoint: you can sign in to the console over `https://`.

### Step 7: Set up backups

Do this on day one, not later. It takes about 20 minutes, and the [Backup and Restore Guide](backup-and-restore-guide.md) walks you through it step by step. In short:

```bash
./scripts/backup.sh                              # take a backup now
./scripts/restore.sh <the-backup-file>.sql.gz    # prove it can be restored (safe, touches nothing live)
```

Then schedule it nightly, store a copy off the server, and keep an encrypted copy of your `.env` and keystore. All three are explained in that guide.

*Database on a different server:* `scripts/backup.sh` backs up the database in Docker only. Use the `pg_dump` approach in [Binary Step 6](#step-6-set-up-backups) with `-h <db-host>`, or your provider's managed snapshots plus a `pg_dump` copy.

> Checkpoint: the restore check ends with `Verification complete - backup is restorable.`

You are done with the Docker setup. For upgrades, see [Upgrading to a new release](#upgrading-to-a-new-release) below.

---

## Binary

These steps are the same ones as above, for Jetty running directly on the server. First decide where Postgres runs:

- Database on this server (localhost): Postgres is installed on the same machine as Jetty.
- Database on a different server: Postgres is on another machine, or is a managed service (AWS RDS, Azure Database, Cloud SQL).

Only Step 1 and Step 4 differ. They are labelled for each case.

### Step 1: Set real secrets

`server/.env` is already excluded from Git.

```bash
chmod 600 server/.env
openssl rand -hex 32     # run once per secret, and copy each result
```

Open `server/.env` and set real values for `POSTGRES_PASSWD`, `JWT_SECRET`, `DB_ENCRYPTION_KEY` (change it only as in [Changing the secrets](#changing-the-secrets)), `TSI_LOOKUP_SALT`, `TSI_BOOTSTRAP_TOKEN`, `TSI_KEYSTORE_PASS` (not `changeit`) and `ALLOWED_ORIGINS`. Set `TSI_DPDP_CMS_ENV=production`. Set `POSTGRES_HOST`: `jdbc:postgresql://localhost:5432` for a database on this server, or `jdbc:postgresql://<db-host>:5432` for one on a different server. Treat files such as `production.env` the same way: never commit real values. Save a copy of the file somewhere safe now. Without `DB_ENCRYPTION_KEY`, your backups cannot be read.

> Checkpoint: no `<placeholder>` values are left in `server/.env`, and `TSI_DPDP_CMS_ENV=production` is set.

### Step 2: Create the signing keystore

```bash
sudo mkdir -p /etc/tsi
sudo keytool -genkeypair -alias tsi_fiduciary -keyalg RSA -keysize 3072 \
  -sigalg SHA256withRSA -dname "CN=Your Organisation Name" \
  -storetype PKCS12 -keystore /etc/tsi/keystore.p12 -validity 3650
```

Enter the same password as `TSI_KEYSTORE_PASS`. Set `TSI_KEYSTORE_PATH=/etc/tsi/keystore.p12` and `TSI_KEYSTORE_ALIAS=tsi_fiduciary` in `server/.env`. Step 3 gives the `tsicms` user access to this file.

### Step 3: Run the app as its own low-privilege user

Do not run it as root or as your own login.

```bash
sudo useradd --system --home /opt/tsi-dpdp-cms --shell /usr/sbin/nologin tsicms
sudo chown -R tsicms:tsicms /opt/tsi-dpdp-cms "$JETTY_BASE" "$TSI_EXPORT_PATH"
sudo chown tsicms:tsicms /etc/tsi/keystore.p12 && sudo chmod 600 /etc/tsi/keystore.p12
sudo -u tsicms ./serve.sh
```

For a long-running service, wrap this in a `systemd` unit with `User=tsicms`, so it keeps running after you log out.

> Checkpoint: `ps -o user= -C java` shows `tsicms`.

### Step 4: Make the database private, and turn on SSL

#### Database on this server (localhost)

In `postgresql.conf`, make Postgres listen only on this machine and turn on SSL:

```
listen_addresses = 'localhost'
ssl = on
ssl_cert_file = '/etc/postgresql/server.crt'
ssl_key_file  = '/etc/postgresql/server.key'
```

Create the certificate (or use one from your CA). A self-signed one is fine, since the app only requires an encrypted connection and does not check who issued the certificate:

```bash
sudo openssl req -new -x509 -days 3650 -nodes -subj "/CN=localhost" \
  -keyout /etc/postgresql/server.key -out /etc/postgresql/server.crt
sudo chown postgres:postgres /etc/postgresql/server.key /etc/postgresql/server.crt
sudo chmod 600 /etc/postgresql/server.key
```

In `pg_hba.conf`, use `hostssl` instead of `host` for the application's entry, so non-SSL connections are rejected. Then restart Postgres and block the port from the internet:

```bash
sudo systemctl restart postgresql
sudo ufw deny 5432/tcp
```

> Checkpoint: `psql -c "SHOW ssl;"` prints `on`, and `ss -tlnp | grep 5432` shows only `127.0.0.1`.

#### Database on a different server

Put the database on a private subnet with no public IP, reachable only from the application server. Prepare and load it exactly as in [Docker Step 2c](#2c-database-on-a-different-server-prepare-it-and-load-the-schema): create the database and user, allow only the application server in `pg_hba.conf` with a `hostssl` line, and load the schema. The `psql` commands are the same. Then:

- Make sure `POSTGRES_HOST` in `server/.env` points to it (Step 1).
- On the database server, open port 5432 only to the application server, for example `sudo ufw allow from <app-server-ip> to any port 5432 proto tcp`. On a managed service, use its security group or firewall rule. Never open it to the internet.

Then give the application its own account, as below.

> Checkpoint: from the application server, `psql "host=<db-host> user=<user> dbname=<db> sslmode=require" -c "SHOW ssl;"` prints `on`, and `nc -zv <db-host> 5432` from any other machine fails to connect. A managed Postgres service normally has SSL on already.

### Step 4b: Give the application its own database account

As in [Docker Step 4b](#step-4b-give-the-application-its-own-database-account), run the script as a Postgres admin, after the schema is loaded:

```bash
psql -h <db-host> -U <admin> -d <db> -v app_password='<a strong password>' -v owner=tsi_admin -f scripts/app-account.sql
```

Then set `POSTGRES_USER=tsi_app` and `POSTGRES_PASSWD=<that password>` in `server/.env`, and allow `tsi_app` in `pg_hba.conf` as you did for the owner. Use the owner account for upgrades and backups.

### Step 5: Start, create the admin, and check

Start the application as in Step 3. Check the log for `Service started in production environment`, and that `curl -s http://localhost:8080/healthz` answers `"status":"ok"` (see Docker Step 5, check 5). Then create the admin account and set each organisation's OTP mode, exactly as in Docker Step 6 (open `/console/setup/init.html` with your `TSI_BOOTSTRAP_TOKEN`).

> Checkpoint: you can sign in to the console over `https://`.

### Step 6: Set up backups

The backup scripts in `scripts/` are written for Docker. On a Binary install, use the same ideas with the commands below. Save this as `/opt/tsi-backup/backup.sh`:

```bash
#!/bin/bash
set -euo pipefail
STAMP=$(date +%Y%m%d_%H%M%S)
OUT=/var/backups/tsi-dpdp-cms; mkdir -p "$OUT"

pg_dump -U tsi_admin -d "$POSTGRES_DB" -F c --no-privileges -f "$OUT/db_${STAMP}.dump"   # the owner account
tar czf "$OUT/exports_${STAMP}.tar.gz" "$TSI_EXPORT_PATH"
tar czf "$OUT/secrets_${STAMP}.tar.gz" /path/to/server/.env "$TSI_KEYSTORE_PATH"

# Encrypt everything into one file before it leaves the server (you will be asked for a passphrase: store it in a password manager)
tar cz "$OUT"/*_"${STAMP}"* | gpg --symmetric --cipher-algo AES256 -o "$OUT/bundle_${STAMP}.tar.gz.gpg"
rm "$OUT"/{db,exports,secrets}_"${STAMP}"*

# Copy it off the server (here: S3 with Object Lock, so it cannot be deleted for 30 days, even with your credentials)
aws s3 cp "$OUT/bundle_${STAMP}.tar.gz.gpg" s3://your-offsite-bucket/tsi-dpdp-cms/ \
  --object-lock-mode COMPLIANCE --object-lock-retain-until-date "$(date -d '+30 days' --iso-8601=seconds)"

find "$OUT" -type f -mtime +7 -delete
```

Schedule it nightly with `crontab -e`:

```
0 2 * * * /opt/tsi-backup/backup.sh >> /var/log/tsi-backup.log 2>&1
```

> Checkpoint: run it once by hand, then actually restore from the result on a spare machine. A backup you have never restored is a guess, not a guarantee.

---

## Organisation separation

This applies to Docker and Binary installs.

Organisations that share one database are kept apart twice. The application checks every request. The database then shows a connection only the rows of the organisation it is working for (row-level security, `db/47`). So a query that forgets the organisation still returns only its rows.

- It works when the application connects as `tsi_app` (Step 4b). The owner account is not subject to it. Dev and demo setups connect as the owner, so nothing changes for them.
- A signed-in operator, an API key and a signed-in person get their own organisation. Sign-in, platform admins, scheduled jobs and the audit chain see all of them.
- A connection that names no organisation sees no rows. To query the database yourself as `tsi_app`, run `SET tsi.org = '*';` first.
- It does not protect against someone who has the `tsi_app` password. They can set the organisation themselves. Keep that password as safe as the owner's.
- Upgrades, backups, restores and key rotation use the owner account.

To switch it off, run this as the owner. It takes effect at once. Run `db/47_row_level_security.sql` again to switch it back on.

```bash
docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < scripts/rls-off.sql
```

(Database on a different server: `psql -h <db-host> -U <owner> -d <db> -f scripts/rls-off.sql`.)

---

## Changing the secrets

`JWT_SECRET`: set the new value and restart. Everyone signs in again.

`TSI_LOOKUP_SALT`: set the new value and restart. Nothing needs re-encrypting. It only makes one-way hashes, such as of IP addresses on consent records, so hashes from before and after the change no longer match.

`DB_ENCRYPTION_KEY`: stored values are encrypted with it, so they must be re-encrypted. Do not only edit `.env`. The application is stopped while this runs, which is usually a few minutes at most.

1. Make the new key and save it somewhere safe first: `openssl rand -hex 32`
2. Run the script. It asks for the new key, stops the application, takes a backup and re-encrypts everything in one step. If anything fails, nothing changes.

   *Database in Docker:*

   ```bash
   ./scripts/rotate-db-key.sh
   ```

   *Database on a different server:* stop the application and take a backup yourself, then run it as a Postgres superuser. A managed service that gives no superuser may refuse to store the new key, and then nothing changes.

   ```bash
   PSQL="psql 'host=<db-host> user=<superuser> dbname=<db> sslmode=require'" ./scripts/rotate-db-key.sh
   ```

3. Set `DB_ENCRYPTION_KEY` in `.env` to the new key.
4. Recreate the containers with `docker compose up -d` (Binary: restart Jetty). `docker start` keeps the old key.

> Checkpoint: you can sign in to the console. Sign-in uses the key, so it fails if `.env` and the database do not match.

Keep the old key for as long as you keep backups made with it. To restore one, give its key: `DB_ENCRYPTION_KEY=<old key> ./scripts/restore.sh <file> --live`. Then the database and `.env` must both use that key again, or rotate to the new one.

---

## Upgrading to a new release

The scripts in `db/` run automatically only when the database is first created. When you upgrade an existing install, you apply the new ones yourself, once. The [release notes](../../RELEASE_NOTES.md) say which. They are written to be safe to run again.

Docker

1. Back up first: `./scripts/backup.sh`
2. Pull the new image and restart:

   ```bash
   docker compose pull && docker compose up -d
   ```

3. Apply the scripts the release notes name. This example is for v0.5.4; `POSTGRES_USER` and `POSTGRES_DB` are the values from your `.env`:

   ```bash
   set -a; source .env; set +a
   for f in db/14_policy_version_backfill.sql db/15_breach_deadline.sql db/16_webhook_deliveries.sql db/17_notification_log.sql; do
     docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < "$f"
   done
   ```

Binary: back up, deploy the new WAR, then run each script with `psql -h <host> -U tsi_admin -d <db> -v ON_ERROR_STOP=1 -f db/<file>.sql` (the owner account) and restart Jetty.

### Upgrading to v0.7.1 (from v0.7)

1. Back up.
2. Stop the application. Leave the database running.
3. Apply `db/49`. It is safe to run again.
4. Deploy the new version.

On a Docker install, `./scripts/db-migrate.sh 49` does steps 1 to 3 ([scripts](../../scripts/README.md)). By hand:

```bash
set -a; source .env; set +a
docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < db/49_app_many_policies.sql
```

(Binary: `psql -h <host> -U <user> -d <db> -v ON_ERROR_STOP=1 -f db/49_app_many_policies.sql`.)

Do not start v0.7 again after `db/49`. It expects one link per audience.

An App linked to more than one policy now names the `policy_id`, not the `audience`, when it calls `get_active_policy`. An App with one policy sends nothing extra.

### Upgrading to v0.7 (from v0.6.2)

First, check your integrations. These calls behave differently in v0.7:

- A request body with a key given twice, with text after the JSON object, or that is not a JSON object gets `400`.
- `record_parent_consent` and `link_user` need an API key. A principal's own token gets `403`.
- A child, or a person with a lawful guardian, cannot give consent or ask for erasure with their own sign-in. Withdrawal still works. Your application acts for the parent or guardian with its API key.
- A withdrawal or erasure by console staff needs a written reason and the person's grievance or rights request reference.
- The audit entry for a withdrawal or erasure is an object with `consent_record_id` and `consents`, not a list.
- Webhooks are sent only to public addresses, and redirects are not followed.

Then upgrade:

1. Back up.
2. Stop the application. Leave the database running.
3. Apply `db/40` to `db/48`, in order. Each is safe to run again.
4. Deploy the new version. Do not start the old one again: it cannot change consent records after `db/42`, and as `tsi_app` it sees no rows after `db/47`.
5. Give the application its own database account: [Step 4b](#step-4b-give-the-application-its-own-database-account). It is optional, but [organisation separation](#organisation-separation) works only with it.

On a Docker install, `./scripts/db-migrate.sh 40` does steps 1 to 3 ([scripts](../../scripts/README.md)). By hand:

```bash
set -a; source .env; set +a
for f in db/4[0-8]_*.sql; do
  docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < "$f"
done
```

(Binary: `psql -h <host> -U <user> -d <db> -v ON_ERROR_STOP=1 -f db/<file>.sql` for each.)

Afterwards:

- Consent records. The database now refuses to change or delete them. A manual correction has to start a transaction and run `SET LOCAL tsi.consent_change = 'on';`.
- Audit. The Audit screen has a Daily checkpoints page. Download the list now and then, and keep it outside the CMS. A nightly check compares consent records with their audit entries.
- Alerts. Point your uptime monitor at `/healthz`, and watch the logs for `[SECURITY_ALERT]`.
- Webhooks. Set `WEBHOOK_ALLOWED_HOSTS` to the hosts your Apps receive webhooks on.
- Erasures made before v0.7. Their free text and files are not cleared automatically. They are cleared only if one of the person's items closes later, or a hold on them ends.
- Exports. An export that cannot be written now shows as failed. On Docker, check [Step 4](#step-4-fix-the-reports-folder-permissions-once).

### Upgrading to v0.6.2 (from v0.6.1)

1. Back up.
2. Stop the application. Leave the database running.
3. Apply `db/29` to `db/39`, in order. Each is safe to run again.
4. Deploy the new version.

On a Docker install, `./scripts/db-migrate.sh 29` does steps 1 to 3 ([scripts](../../scripts/README.md)). By hand:

```bash
set -a; source .env; set +a
for f in db/29_personas.sql db/30_retention_dates.sql db/31_app_purposes.sql db/32_ask_again.sql db/33_widget.sql db/34_visitor_transfer.sql db/35_online_visitor.sql db/36_app_activation.sql db/37_widget_integrations.sql db/38_legal_basis_clause.sql db/39_child_restricted.sql; do
  docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < "$f"
done
```

(Binary: `psql -h <host> -U <user> -d <db> -v ON_ERROR_STOP=1 -f db/<file>.sql` for each.)

If the old version recorded consent after `db/30` ran, run `db/30` again once the new version is up.

Afterwards, each DPO should go through this list.

- Apps. Review each App marked not reviewed under Apps, and activate it. A new App cannot use the CMS until it is activated.
- Purposes per App. To limit an App to some purposes, the platform administrator first sets the App's type (and web addresses, for a website). The DPO then links it under DPO console -> Apps. Existing Apps are type `other`, unlinked, and work as before.
- Permissions. `db/31` gives the built-in DPO role `apps:link`. `db/33` gives it `widget:read` and `widget:write`, and gives Operator `widget:read`. Add these yourself to any custom role that needs them.
- Hosted widget. A website's widget is set up under Apps -> Manage -> Hosted widget. Anonymous visitors are deleted only where a DPO sets a retention period there.
- Website notice. Before activating a widget, publish the website notice as a policy of the persona `online_visitor`. `db/35` renames the persona `visitor` to `online_visitor`, in policies too. A visitor policy that also names other personas needs a new version that names only `online_visitor`. `db/35` also removes the purpose links of website Apps, so their API keys are no longer limited to some purposes.
- Personas. Open Settings -> Personas and check the list. It holds the defaults and every persona already used in that organisation's policies, misspelt ones included.
- Google tags. `db/37` adds one column and changes nothing for an existing widget. For each website that uses Google tags, open Apps -> Manage -> Set up widget -> Google tags. See [Google Tag Manager and Google Consent Mode](system-integration-guide.md#google-tag-manager-and-google-consent-mode). If the website sends a Content Security Policy, the CMS must already be in `script-src` and `connect-src`. The Tag Manager route also needs `googletagmanager.com`, which the site's own Tag Manager snippet already needs.
- Legitimate uses. `db/38` adds two columns. Nothing changes until a policy is next published. The next version of each policy must give every purpose a `legal_basis_type`. Every `legitimate_use` or `legal_obligation` purpose also needs a `legitimate_use_clause`, from 7(a) to 7(i). Without these, the version cannot be sent for review. Approved versions keep working. Review any purpose labelled "Contractual Necessity": the DPDP Act has no such ground. See the [Implementation Guide](implementation-guide.md).
- Children (DPDP s.9(3)). `db/39` adds `ropa_entries.child_restricted`, false by default. Nothing changes until a DPO marks a purpose `"child_restricted": true` in a new policy version. To check it ran, this returns one row: `SELECT column_name FROM information_schema.columns WHERE table_name = 'ropa_entries' AND column_name = 'child_restricted';`. Then:
  - Mark the purposes that track, monitor behaviour or target ads, in every language. Each must rest on consent, or the version cannot be sent for review. Marking a mandatory purpose only warns, but then a child could never use the service.
  - Once the version is live, the CMS refuses a child's "yes" for a marked purpose, even with a guardian's consent. `record_consent` answers `403`, the wallet refuses too, and the audit log records `CHILD_RESTRICTED_REFUSED`. `validate_consent` answers `consent_granted: false` with `reason: RESTRICTED_FOR_CHILD`, even for a "yes" given earlier. Adults are not affected.
  - RoPA activities derived before the upgrade show as not restricted until their policy is next published. Then the registry shows "Not for children", and the Restricted for children filter and CSV column fill in.
  - Tell integrators three things. Handle `RESTRICTED_FOR_CHILD` like any other refusal. Leave marked purposes off a child's consent screen. Declare children (`is_minor: true` or `record_parent_consent`): the CMS only protects children it is told about. See the [Parental Consent Guide](parental-consent-guide.md).
- Purpose IDs. No migration. `validate_consent` now matches `required_purpose_id` exactly, capitals included, like the rest of the CMS. An App that sends another spelling now gets `consent_granted: false`, and stops processing. Before you deploy, ask App teams to check the IDs they send against the policy.
- Notices. No migration. The next version of each policy must carry `withdrawal_info`, `links.withdraw_consent_url`, `board_complaint_info` and `grievance_redressal_info` in every language. They say how and where to withdraw consent, how to complain to the Data Protection Board, and how to reach the DPO. Without them, the version cannot be sent for review. Live versions keep working. Agree the withdrawal page with each App team first. It must work, and withdrawing must be as easy as consenting. See the [Implementation Guide](implementation-guide.md).
- DPO contact. No migration. Replies to grievances and rights requests now carry `dpo_contact`, taken from the policy. Tell App teams to show it. The CMS does not add it to notification texts. Add it yourself under Settings -> Notification Messages, in each grievance and rights request message.
- Erasure. No migration. An erasure request now also raises purge requests for purposes resting on `7(a)`, data the principal gave of their own accord, for the Apps linked to them. Tell the teams running those Apps to expect them. Data they must keep (still needed, or kept by law) should be reported on the request, not deleted.
- Overdue retention. Run a compliance check, then open Compliance Enforcement -> Overdue Retention. It lists purposes already past their corrected retention date. No purge is raised for them until the DPO confirms.

### Upgrading to v0.6

Apply `db/18` to `db/28`, in this order. Each is safe to run again; run them as the database owner or a superuser.

```bash
set -a; source .env; set +a
for f in db/18_audit_ledger_integrity.sql db/19_operator_access.sql db/20_roles.sql db/21_consent_capture.sql \
         db/22_grievance_enhancements.sql db/23_rights_requests.sql db/24_nominations_and_purposes.sql \
         db/25_purge_and_legal_holds.sql db/26_breach_board_intimation.sql db/27_purge_processor_obligation.sql \
         db/28_one_live_policy_version.sql; do
  docker compose exec -T postgres_db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < "$f"
done
```

(Binary: `psql -h <host> -U <user> -d <db> -v ON_ERROR_STOP=1 -f db/<file>.sql` for each.)

- `db/28` allows only one live version per policy. It stops with a message if a policy already has two ACTIVE versions (archive the older one, then run it again).
- `db/18` makes the audit trail append-only and numbers the existing rows; on a large audit table allow a few minutes. Take the backup first.
- Before you deploy, make sure `.env` has real secrets: production now refuses to start on a placeholder, or a `JWT_SECRET` shorter than 32 characters.
- Optional settings (all described in `production.env`; leave them unset for the defaults): `MFA_ENFORCE`, `TOKEN_TTL_MINUTES`, `TRUSTED_PROXY`, `WIDGET_APP_PER_MINUTE`, `WIDGET_ADDRESS_PER_MINUTE`, `WIDGET_ADDRESS_NEW_VISITORS_PER_HOUR`, `WIDGET_DAILY_NEW_VISITORS`, `ACCESS_SLA_DAYS`, `CORRECTION_SLA_DAYS`, `PURGE_COMPLETION_SLA_DAYS`, `POLICY_CACHE_TTL_SECONDS`, `WEBHOOK_ALLOWED_HOSTS`, `FAILED_LOGIN_ALERT_THRESHOLD`. Set `WEBHOOK_ALLOWED_HOSTS` to the hosts your Apps receive webhooks on. If you run behind nginx or another proxy, set `TRUSTED_PROXY` to its address.

After upgrading to v0.6, check:

- MFA: every ADMIN, DPO and AUDITOR is asked to enrol an authenticator app at their next login (production). Tell them beforehand, and keep one ADMIN's phone details safe, since a lost authenticator needs another ADMIN to reset it.
- Everyone must sign in again, because sessions use the new format.
- Access control: role and tenant checks are enforced from the start. After a normal week of use, read the `ACCESS_DENIED` events in the audit page to catch any legitimate use that is being refused ([guide](../security/access-control-rollout.md)).
- Minors: consent for a child is accepted before the guardian's verification arrives, but `validate_consent` refuses it until the guardian is verified. Follow up with the Guardian Consent Audit on the Principals page and the `CONSENT_CAPTURE_WARNING` events until each has a verified guardian log.
- Audit chain: the daily check writes its result to the audit page; the first run should report the chain as intact.
- Security controls outside the CMS: fill in the table in [Key management](../security/KEY_MANAGEMENT.md) (disk encryption, encrypted backups, TLS, restore rehearsal).

After upgrading, check:

- The output of `db/14_policy_version_backfill.sql`. It prints a `NOTICE` for any policy it could not safely renumber, and a final count of consent rows still without a version.
- Each organisation's OTP mode in Settings -> Rights Management App. In production, an organisation still on `DUMMY_OTP` cannot log its principals in until it is switched to Email or Mobile OTP.
