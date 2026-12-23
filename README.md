# ozard

Self-hosted invitations and onboarding for home media servers. You create an invite link;
the invitee opens it, picks a username and password, and gets an account on every server
the invite covers:

- **Jellyfin** (12.x, admin API key)
- **Navidrome** (0.65+, native API with an admin username and password)
- **Nextcloud** (35, admin username and app password)
- **Immich** (4.x, admin API key with user-management permissions)

The app was called invite-hub before. The Python package, container and database file keep that
name so existing installs can upgrade without losing data.

After signing up, invitees see a guide page with each server's public URL, app links and an
optional Seerr (Jellyseerr/Overseerr) link. The UI is in English and Dutch.

One container, SQLite, no Redis or Postgres. Exact provider API calls and the versions they
were checked against are in [docs/providers.md](docs/providers.md).

## Install

You need Docker with the compose plugin. In the folder that holds this README
(every `sh` block below can be run in order with `python3 scripts/run_readme.py`):

```sh
cp .env.example .env
sed -i "s|^SECRET_KEY=.*|SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')|" .env
sed -i "s|^PUID=.*|PUID=$(id -u)|; s|^PGID=.*|PGID=$(id -g)|" .env
mkdir -p data
```

Now edit `.env`: set `PUBLIC_URL` to the address people will use (e.g.
`https://invite.example.com`), `TZ`, and `TRUSTED_PROXIES` (see the Apache section). Every
variable is documented in [.env.example](.env.example) and checked at startup; a bad value
stops the container with a message that says what to change.

```sh
docker compose up -d --build
docker compose ps
curl -fsS --retry 10 --retry-delay 2 --retry-all-errors http://127.0.0.1:5690/health
```

Open the site through your reverse proxy. The first visit asks you to create the admin
account. Then add your servers on the dashboard. Each server is saved only after a full
connection test passes: reach the server, log in, confirm admin rights, create a throwaway
user and delete it again. Each step is shown separately, with a "Copy diagnostics" button
that leaves out secrets.

Two URLs per server:

- **URL used by this app**: how the container reaches the server, e.g.
  `http://jellyfin:8096` or `http://192.168.1.10:4533`. A container often cannot resolve your
  public host name; the test tells you if that is the problem (DNS vs refused vs TLS vs
  timeout).
- **Public URL shown to invitees**: e.g. `https://jellyfin.example.com`.

If `./data` is not writable, the container prints the exact `chown` command to run.

## Apache reverse proxy

The compose file binds to `127.0.0.1:5690` only, so Apache on the same host must proxy to
it. Enable the modules once: `a2enmod proxy proxy_http headers ssl`.

```apache
<VirtualHost *:443>
    ServerName invite.example.com

    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/invite.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/invite.example.com/privkey.pem

    ProxyPreserveHost On
    ProxyPass        / http://127.0.0.1:5690/
    ProxyPassReverse / http://127.0.0.1:5690/
    RequestHeader set X-Forwarded-Proto "https"
    # mod_proxy adds X-Forwarded-For and X-Forwarded-Host itself.
</VirtualHost>
```

ozard only believes `X-Forwarded-*` headers from addresses in `TRUSTED_PROXIES`. With the
port published on `127.0.0.1`, Apache's requests reach the container from the Docker bridge
gateway, so set for example:

```
TRUSTED_PROXIES=172.16.0.0/12
```

If it is empty and every request comes from a private address, the log warns you once.
Without it, rate limits see Apache's address for every visitor.

## Upgrade

After updating the source (e.g. `git pull`), rebuild and restart. Database migrations run
automatically at startup.

```sh
docker compose up -d --build
curl -fsS --retry 10 --retry-delay 2 --retry-all-errors http://127.0.0.1:5690/health
```

## Backup and restore

Everything lives in `./data` (the SQLite database). Stop the container for a consistent copy.
Keep `.env` too: without the same `SECRET_KEY`, stored server credentials cannot be decrypted.

```sh
docker compose stop
tar czf invite-hub-backup.tgz data .env
docker compose start
```

Restore:

```sh
docker compose down
rm -rf data
tar xzf invite-hub-backup.tgz
docker compose up -d
curl -fsS --retry 10 --retry-delay 2 --retry-all-errors http://127.0.0.1:5690/health
```

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check .
.venv/bin/mypy
.venv/bin/pytest
```

GitHub CI runs only lint, types and the tests above; it never uses Docker.

### Testing in your lab

These need Docker, so run them on a lab machine, not on GitHub. Check that the README
commands still work (this builds and starts the container, then backs up and restores it;
use a scratch copy of the repo, because it creates `.env` and `data/`):

```
python3 scripts/run_readme.py README.md
```

Integration tests start real Jellyfin, Navidrome, Nextcloud and Immich containers:

```
docker compose -f tests/integration/docker-compose.yml up -d
python tests/integration/seed.py tests/integration/creds.json
pytest -m integration tests/integration
```

## Notes and limits

- Navidrome has no "disabled" flag. Disabling a Navidrome account replaces its password with
  an unknown random one; re-enabling is not possible (delete and re-invite instead).
- Immich has no usernames and no disable flag. Invites that include Immich require an email
  address; "disable" is Immich's soft delete, which Immich hard-deletes after its own delay
  (7 days by default).
- If one server fails during sign-up, the others are kept and the failure is listed under
  Users with a one-click retry. The invitee's password is kept encrypted only until the retry
  succeeds, and at most 7 days.
- There is no email sending: "join link" on the Users page is for you to copy.

## Dependencies and licenses

All runtime dependencies are permissively licensed and compatible with MIT:
FastAPI (MIT), Uvicorn (BSD-3), SQLAlchemy (MIT), Alembic (MIT), Jinja2 (BSD-3), httpx (BSD-3),
python-multipart (Apache-2.0), argon2-cffi (MIT), PyOTP (MIT), cryptography (Apache-2.0/BSD),
itsdangerous (BSD-3), tzdata (Apache-2.0). No Wizarr code is used.

License: MIT (see LICENSE).
