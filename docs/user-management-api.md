# Users and Identity Management API

All endpoints in this service use the required prefix:

```text
/Fatima-Bazzoun-Zeina
```

## Authentication and authorization

`POST /users/login` validates a username or email plus password against the
stored Werkzeug password hash. A successful login returns a JWT whose identity
is the user ID. Clients send it to protected endpoints as:

```http
Authorization: Bearer <access_token>
```

`require_user_roles` verifies the JWT, loads the user, requires an `Active`
account, and then checks the role. User responses use a safe serializer that
never includes `password_hash`, a password, or any token.

| Role | API 3 update | API 4 delete | API 5 list | API 6 get by username |
| --- | --- | --- | --- | --- |
| Security Administrator | Any permitted profile | Yes, subject to safeguards | Yes | Any user |
| Security Analyst | Denied | Denied | Denied | Denied |
| Regular Employee/User | Own profile only | Denied | Denied | Own account only |
| Auditor | Denied | Denied | Yes | Any user |

## Existing APIs retained

### Register

`POST /Fatima-Bazzoun-Zeina/users/register`

The request body requires `full_name`, `username`, `email`, `password`,
`department`, and `role`. Public self-registration can create only a regular
employee account. An active Security Administrator JWT is required when
creating a privileged role. Usernames and emails are unique without regard to
case; the email is an independent field, not derived from the username.

Success: `201`

```json
{
  "message": "User registered successfully",
  "user_id": 12,
  "username": "new_employee",
  "email": "new.employee@example.test",
  "role": "Regular Employee/User"
}
```

### Login

`POST /Fatima-Bazzoun-Zeina/users/login`

Send either `username` or `email`, plus `password`. Only active accounts can
log in. Success returns `200` with `message`, `access_token`, and `role`.
Invalid credentials, inactive accounts, and suspended accounts return `401`
without revealing which check failed.

## APIs completed in this batch

### API 3 — Update user information

`PUT /Fatima-Bazzoun-Zeina/users/{id}`

Allowed JSON properties are exactly `full_name`, `email`, and `department`.
Each must be a non-empty string within the model limit; the email must be valid
and unique. Fields such as `username`, `password`, `password_hash`, `role`, and
`account_status` are rejected rather than silently ignored.

Success: `200`

```json
{
  "message": "User updated successfully",
  "user": {
    "id": 7,
    "full_name": "Updated Name",
    "username": "employee_one",
    "email": "updated.employee@example.test",
    "department": "Security Operations",
    "role": "Regular Employee/User",
    "account_status": "Active"
  }
}
```

### API 4 — Delete user

`DELETE /Fatima-Bazzoun-Zeina/users/{id}`

Only an active Security Administrator can delete a user. The implementation
uses a guarded hard delete: it first rejects self-deletion, preserves at least
one active administrator, and refuses deletion (`409`) while `Asset.owner_id`
references the user. It also catches a database foreign-key error from any
other present or future related table. No cascade is configured, so assets,
asset history, and unrelated records are never deleted as a side effect.

Hard deletion is appropriate here only after those checks because the
assignment explicitly requires a delete API and the existing account-status
values do not include a `Deleted` lifecycle state. If business requirements
later need recoverable deactivation, add an explicit archived/deleted state and
retain the same foreign-key safeguards rather than hiding a delete as an
untracked update.

Success: `200`

```json
{
  "message": "User deleted successfully",
  "user_id": 7
}
```

### API 5 — Retrieve all users

`GET /Fatima-Bazzoun-Zeina/users`

Only an active Security Administrator or Auditor may call this endpoint.

Success: `200`

```json
{
  "users": [
    {
      "id": 1,
      "full_name": "Example User",
      "username": "example_user",
      "email": "example.user@example.test",
      "department": "IT",
      "role": "Auditor",
      "account_status": "Active"
    }
  ]
}
```

### API 6 — Retrieve user by username

`GET /Fatima-Bazzoun-Zeina/users/{username}`

An active administrator or auditor may retrieve any account. An active regular
employee may retrieve only the account identified by their own username. The
lookup is case-insensitive and returns `404` for an unknown username.

Success: `200`

```json
{
  "user": {
    "id": 1,
    "full_name": "Example User",
    "username": "example_user",
    "email": "example.user@example.test",
    "department": "IT",
    "role": "Auditor",
    "account_status": "Active"
  }
}
```

## Response codes

| Code | Meaning |
| --- | --- |
| `200` | Successful login, update, delete, list, or single-user retrieval. |
| `201` | User registration succeeded. |
| `400` | Invalid/missing JSON, invalid field, invalid email, forbidden update field, or no actual update. |
| `401` | Missing/invalid JWT, inactive/suspended account, or invalid login credentials. |
| `403` | Authenticated role is not permitted, including a regular employee changing another account. |
| `404` | Requested user does not exist. |
| `409` | Duplicate username/email, deletion blocked by a related record, or deletion would remove the last active administrator. |

## Safe database behavior and testing

No migration is needed for this batch: the preserved SQLite database already
has `asset.owner_id`. The model maps that existing restrictive relationship so
user deletion can check it. No command in this batch recreates, resets, or
deletes `instance/security.db`.

Run the automated tests with:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The tests use an in-memory database and include successful, invalid, and
unauthorized registration/login/user-management paths plus an Asset Management
regression request. The Postman collection is deliberately prepared without
credentials or screenshots; set its environment variables locally before
manual verification.

## Postman preparation and safe sample data

The local v3 collection is at
`postman/collections/user-management`, with its credential-free environment
template at
`postman/environments/User-Management.local.example.environment.yaml`.

1. Start the Flask application locally and select **User Management Local
   Example** in Postman Local View.
2. Fill the disabled username/password variables with local test-account
   values, then enable them. Do not save passwords or JWTs to source control.
3. Run the four login requests first; their response scripts store each JWT in
   the selected local environment for the current session.
4. Set `employee_user_id`, `target_user_id`, `other_user_id`,
   `deletable_user_id`, `target_username`, `unique_update_email`, and
   `duplicate_email` using disposable local accounts. A target email must be
   unused; the duplicate email must belong to a different account.
5. Use an unowned disposable regular account for `deletable_user_id`. Do not
   use an account that owns assets or a real teammate account. Run the
   employee-denied deletion request before the administrator-success deletion
   request.

The collection includes these requested verification requests:

| Scenario | Request |
| --- | --- |
| Administrator update succeeds | `04-update-user-as-administrator` |
| Employee updates own account | `05-update-own-user-as-employee` |
| Employee update of another account is denied | `06-update-other-user-as-employee-denied` |
| Duplicate email is rejected | `07-update-duplicate-email` |
| Invalid email is rejected | `08-update-invalid-email` |
| Administrator deletion succeeds | `09-delete-user-as-administrator` |
| Employee deletion is denied | `10-delete-user-as-employee-denied` |
| Users list succeeds for administrator/auditor | `11-list-users-as-administrator`, `12-list-users-as-auditor` |
| Existing user lookup succeeds | `13-get-existing-user-as-administrator` |
| Unknown user lookup returns `404` | `15-get-nonexistent-user` |

The collection also includes employee-own lookup and analyst-denied lookup to
demonstrate the remaining role boundaries. No collection request has been run
against the live database as part of this code batch, and no screenshots have
been created.
