# Provider APIs used by invite-hub

Verification status, per the working method:

| Provider  | Version targeted | Source of truth                                         | Probed live with curl? |
|-----------|------------------|---------------------------------------------------------|------------------------|
| Navidrome | 0.65.0           | source at tag v0.65.0 (`server/`, `model/`, `core/`)    | Not yet (no Docker on dev box). CI integration job does. |
| Jellyfin  | 12.4             | source at tag v12.4 (`Jellyfin.Api/Controllers`)        | Not yet. CI integration job. |
| Nextcloud | 35.0.x           | admin + developer manual, `apps/provisioning_api` src   | Not yet. CI integration job. |
| Immich    | 4.0.0            | source on `main` at 4.0.0 (`server/src/controllers`)   | Not yet. CI integration job. |

Everything below was read in source or official docs on 2026-12-19. Items marked
**unverified** are inferences; `tests/integration` exercises each of them against the
pinned container and fails if they are wrong. Update this file with what you observe.

Common rules in our client (`invite_hub/providers/base.py`):

- Timeouts: 5 s connect, 15 s read.
- Auth errors (HTTP 401/403, Subsonic 40/41/44, HTTP 429) are **never retried**.
- Only idempotent requests (GET, PUT, DELETE) are retried, at most 3 attempts, and only on
  timeout / connection refused, with exponential backoff (0.5 s, 1 s). POST is never retried.
- Network failures are classified as DNS, TCP refused, TLS, timeout or HTTP error.

---

## Navidrome 0.65 (native API, not Subsonic)

Subsonic `createUser`, `updateUser`, `deleteUser`, `changePassword` return **HTTP 501**
(`server/subsonic/api.go`, `h501`). This is bug 1 in the spec; we do not use Subsonic.

| Purpose | Request | Notes |
|---|---|---|
| Login | `POST /auth/login` JSON `{"username","password"}` | 200 `{id,name,username,isAdmin,token,...}`; 401 `{"error":"Invalid username or password"}` |
| Auth header | `X-ND-Authorization: Bearer <token>` | Each `/api/*` response returns a refreshed raw token in the same header; we keep the newest. |
| List users | `GET /api/user` | admin only, else 403 |
| Get user | `GET /api/user/{id}` | |
| Create user | `POST /api/user` JSON `{userName,name,email,password,isAdmin}` | **200** `{"id":"..."}`. Server does not require a password; we do. Duplicate: 400 `{"errors":{"userName":"ra.validation.unique"}}` |
| Update user | `PUT /api/user/{id}` | **full replacement**: GET first, change, PUT whole object. Empty `password` keeps the current one. Admin needs no `currentPassword` for other users. |
| Delete user | `DELETE /api/user/{id}` | 200 `{}` |
| List libraries | `GET /api/library` | admin only; `id` is an int. Multi-library since 0.58.0. |
| Set user libraries | `PUT /api/user/{id}/library` JSON `{"libraryIds":[1,2]}` | 400 for empty list or admin user. Not settable on create. |
| Seed first admin (tests) | `POST /auth/createAdmin` JSON `{"username","password"}` | only when no users exist |

**Lockout.** `AuthRequestLimit`=5 per `AuthWindowLength`=20 s, per client IP, on
`/auth/login`. It counts **every** login, successful ones too, and returns **429** with
`Retry-After`. Subsonic has a separate failures-only limiter that answers code 40 (or 44)
during lockout, indistinguishable from a wrong password. Consequences in our client:

- we cache the JWT per server + credential fingerprint and only log in again on 401;
- a test-connection costs exactly one login;
- 429 maps to `LOCKED_OUT` ("wait 20 s"); two auth failures within 20 s map to
  `AUTH_FAILED` with the "possibly locked out" hint.

**Discrepancy with the spec:** Navidrome has **no disabled/locked user flag**
(`model.User`). `disable_user` replaces the password with a random one that nobody knows;
`enable_user` returns `UNSUPPORTED` (the invitee must get a new password from the admin, or
be deleted and re-invited).

## Jellyfin 12.4

Auth: `Authorization: MediaBrowser Token="<api key>"`. In 12.x, `X-Emby-Token` and the
other legacy headers only work when `EnableLegacyAuthorization` is on (default **off** in
12.4, on in 10.11). Every API key carries the Administrator role.

| Purpose | Request | Notes |
|---|---|---|
| Server reachable | `GET /System/Info/Public` | no auth |
| Admin check | `GET /Auth/Keys` | `RequiresElevation`; 401 bad key, 403 not admin |
| List users | `GET /Users` | |
| Create user | `POST /Users/New` JSON `{"Name","Password"}` | 200 `UserDto` (unverified fields: `Id`, `Policy`). Duplicate name: 400 "A user with the name ... already exists." |
| Get user | `GET /Users/{id}` | 404 if unknown |
| Set policy | `POST /Users/{id}/Policy` full `UserPolicy` | 204. `AuthenticationProviderId` and `PasswordResetProviderId` are required; omitted fields reset to constructor defaults, so we GET the user and post its whole policy back. Fields: `IsDisabled`, `IsHidden`, `IsAdministrator`, `EnableRemoteAccess`, `EnableAllFolders`, `EnabledFolders`. |
| Set password | `POST /Users/Password?userId={id}` JSON `{"NewPw"}` | 204. No current password needed: API keys are admin. Revokes the user's sessions. |
| Delete user | `DELETE /Users/{id}` | 204 / 404 |
| List libraries | `GET /Library/VirtualFolders` | id field `ItemId` (string GUID, used in `EnabledFolders`; **unverified** that they match) |
| User login | `POST /Users/AuthenticateByName` JSON `{"Username","Pw"}` with `Authorization: MediaBrowser Client=..., Device=..., DeviceId=..., Version=...` | 401 wrong password, 403 disabled |
| Seed admin (tests) | `POST /Startup/Configuration`, `POST /Startup/User`, `POST /Startup/Complete`, then `POST /Auth/Keys?app=...` | |

Lockout is per user, not per IP: after `LoginAttemptsBeforeLockout` failures the account is
set `IsDisabled=true` permanently. A policy value of `0` is stored as 3; `-1` means never.
We never send that field changed.

## Nextcloud 35 (OCS Provisioning API)

Auth: HTTP Basic with the admin username and an **app password** (Settings → Security);
headers `OCS-APIRequest: true`, `Accept: application/json`. We use **v2** paths
(`/ocs/v2.php/...`), where the HTTP status mirrors the OCS status (997→401, 998→404,
codes <200 or >600 → 400).

| Purpose | Request | Notes |
|---|---|---|
| Current user + admin check | `GET /ocs/v2.php/cloud/user` | admin if `"admin"` in `groups` (path **unverified**) |
| List users | `GET /ocs/v2.php/cloud/users` | `ocs.data.users` is a list of ids |
| Get user | `GET /ocs/v2.php/cloud/users/{id}` | 404 if unknown |
| Create user | `POST /ocs/v2.php/cloud/users` form `userid,password,displayName,email,groups[],quota` | `quota` in bytes from the invite's storage limit; omitted = Nextcloud's default quota. 400 with meta 102 exists, 107 password policy (message shown to the user), 104 group missing, 110 email required |
| Disable / enable | `PUT /ocs/v2.php/cloud/users/{id}/disable` / `.../enable` | |
| Set password | `PUT /ocs/v2.php/cloud/users/{id}` form `key=password&value=...` | 107 password policy, 101 too long, 112 backend cannot change passwords. Needs password confirmation, like create. Max 50 edits per 10 min per admin. |
| Delete | `DELETE /ocs/v2.php/cloud/users/{id}` | |
| List groups ("libraries") | `GET /ocs/v2.php/cloud/groups` | path **unverified** |
| User login check | `GET /ocs/v2.php/cloud/user` with the user's basic auth | |

Create, disable, enable and delete carry `#[PasswordConfirmationRequired]`. **Unverified**
whether an app password satisfies it; if it does not, the test-connection's
create step fails with 403 and the UI tells the admin so. Brute-force protection is per IP:
failures add delay up to 25 s and 10 failures in 30 min give **429**. We never retry 401.

## Immich 4.0.0

Auth: `x-api-key: <key>`. Keys are permission-scoped. Required permissions:
`user.read`, `adminUser.create`, `adminUser.read`, `adminUser.update`, `adminUser.delete`
(or `all`). The key's owner must be an admin.

| Purpose | Request | Notes |
|---|---|---|
| Version | `GET /api/server/version` | no auth |
| Current user + admin check | `GET /api/users/me` | `isAdmin` |
| List users | `GET /api/admin/users` | |
| Create user | `POST /api/admin/users` JSON `{email,name,password,shouldChangePassword,notify,quotaSizeInBytes}` | `quotaSizeInBytes` from the invite's storage limit; `null` = unlimited. duplicate email: 400 "Email is not available" |
| Soft delete ("disable") | `DELETE /api/admin/users/{id}` JSON `{"force":false}` | restorable until `user.deleteDelay` (default 7 days) |
| Set password | `PUT /api/admin/users/{id}` JSON `{password,shouldChangePassword}` | needs `adminUser.update`. 4.x prefers `PATCH` and plans to remove `PUT` in 5.x. |
| Restore ("enable") | `POST /api/admin/users/{id}/restore` | |
| Delete | `DELETE /api/admin/users/{id}` JSON `{"force":true}` | A soft-deleted user answers **400 "User not found"** (seen in the lab on 2026-12-19). We then check the user list: gone = done; soft-deleted = restore, then delete again. |
| User login | `POST /api/auth/login` `{email,password}` | 401 wrong password |
| Seed admin (tests) | `POST /api/auth/admin-sign-up`, login, `POST /api/api-keys` `{name,permissions:["all"]}` | |

**Discrepancies with the spec:** Immich has no username (users are identified by email),
so an invite that includes Immich makes the email field required, and the chosen username
becomes the Immich display name. Immich has no disable flag; we use soft delete + restore,
which means a "disabled" Immich user is hard-deleted by Immich after `deleteDelay` days.
Immich has no per-user library access setting, so `list_libraries` returns an empty list.
