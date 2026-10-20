# Service 1 Concise Postman and Screenshot Handoff

Use this single collection for Service 1:
`postman/imports/User-Management.postman_collection.json`.
For this prepared machine, import the private ready-to-run environment:
`instance/postman/User-Management.ready.local.postman_environment.json`.
It contains locally generated credentials. Never commit, share, or screenshot
its values. The blank file in `postman/imports/` is a portable template, not the
environment to use for this prepared local run.

There are **27 requests**, selected for distinct assignment evidence and
necessary safe setup. They are expected outcomes to verify, not a claim of live
execution. The previous automated result remains **445 tests passed**.
Pytest was not rerun for this collection/documentation-only simplification.

## Setup

1. Keep the intended backend running at `http://127.0.0.1:5000`. If it is not
   running, start it from the repository root using the existing ignored .env:

   ```powershell
   .\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000
   ```

   Do not start a second process on the same port. No migration or database reset
   is needed for this collection-only change.
2. Import the one collection and private ready-to-run environment into Postman
   Desktop. If the collection was already imported, replace/update it rather
   than running an older duplicate.
3. Select **Service 1 - Ready Local (PRIVATE)**. The backend URL and administrator
   credentials are already populated. Disposable profile inputs are supplied
   locally and refreshed automatically by registration scripts. Tokens and IDs
   intentionally begin empty: real responses populate them. Do not fill them
   with invented values or export the populated environment.
4. Send **S1-01 Login administrator** first using JSON POST, not browser GET.
   Its response script captures `admin_token`.
5. Continue with S1-02 through S1-27 in their displayed order. Capture the
   required database evidence at the indicated pauses, before deletion.

### One-time local administrator setup

The first administrator was provisioned locally, not through public registration.
Setup creates one new disposable Active Security Administrator with a generated
hashed password, backs up SQLite first, and verifies existing rows are unchanged.
It does not reset passwords, alter existing accounts, restart Flask, or weaken
registration permissions. The setup helper and populated environment remain
ignored under `instance/`; neither belongs in the service commit. Setup refuses
to overwrite an existing prepared environment. Do not rerun it just to retake
screenshots: reuse the private environment and start at S1-01.

For subsequent services, reuse verified local test credentials and automatic
ID/token capture where possible. Account provisioning is an explicit local
prerequisite, never an unauthenticated administrator API.

Commit scope is reviewed separately against the assignment. Do not automatically
include convenience helpers, generated setup artifacts, duplicate Postman formats,
or optional handoff notes. Pytest remains local. No staging, commit, or push follows
from preparing this environment; student approval is still required.

## Why two disposable accounts are necessary

S1-02 creates the primary employee used for self-service and the role lifecycle.
S1-04 creates a second employee used for another-user authorization, duplicate
email, administrator update, and successful deletion. Both use unique generated
names/emails and generated local passwords. Existing real accounts are never
used as mutation targets.

The primary employee's same JWT is reused while an administrator changes its
role to Analyst, then Auditor, then back to Employee. Scripts set
`analyst_token` and `auditor_token` aliases only at the appropriate step.
They are cleared as their role phase ends. No separate analyst/auditor account
registration or login is needed. Repeating a successful update unchanged may
correctly return 400 (no changes); restart the disposable setup/order when you
need a fresh complete evidence sequence.

Do not rerun later role-phase requests out of order: a token's permissions
follow the current database role. Re-running setup creates fresh disposable
accounts rather than overwriting earlier users. Keep those users until their
evidence is captured; this collection deletes only the second disposable user.

## Exact execution order and assignment mapping

| Order | Exact request name | Expected HTTP | Assignment evidence |
| --- | --- | --- | --- |
| S1-01 | S1-01 Login administrator | 200 | API 2 successful username/password login and JWT issuance. |
| S1-02 | S1-02 Register disposable employee | 201 | API 1 registration, required fields, hashed storage explanation, independent email, and actual creation date. |
| S1-03 | S1-03 Login employee using email | 200 | API 2 email/password login; supplies the ordinary employee JWT for self-service evidence. |
| S1-04 | S1-04 Register disposable deletion target | 201 | Disposable second user required for another-user authorization, uniqueness, and deletion evidence. |
| S1-05 | S1-05 Reject duplicate username | 409 | API 1 duplicate-username handling. |
| S1-06 | S1-06 Reject missing required field | 400 | Registration required-field validation and meaningful input errors. |
| S1-07 | S1-07 Reject invalid email | 400 | Registration email-format validation. |
| S1-08 | S1-08 Reject short password | 400 | Registration password requirements; short is deliberately invalid, not a credential. |
| S1-09 | S1-09 Reject public privileged role | 403 | Self-registration cannot grant administrator privileges. |
| S1-10 | S1-10 Reject incorrect password | 401 | API 2 failed authentication with a generic Invalid credentials error. |
| S1-11 | S1-11 Reject missing JWT | 401 | Missing authentication information on a protected API. |
| S1-12 | S1-12 Administrator updates another user | 200 | API 3 update name, email, and department with administrator permission. |
| S1-13 | S1-13 Employee updates own profile | 200 | Employee self-service profile update. |
| S1-14 | S1-14 Reject employee update of another user | 403 | Same update API as the administrator request, denied when the employee targets another user. |
| S1-15 | S1-15 Reject duplicate email update | 409 | Email uniqueness on API 3; other_email was captured from the successful administrator update. |
| S1-16 | S1-16 Employee retrieves own username | 200 | API 6 existing-user retrieval and employee own-profile access; explain the safe user response wrapper. |
| S1-17 | S1-17 Administrator views roles and permissions | 200 | Administrator can view the four roles and their implemented Service 1 permissions. |
| S1-18 | S1-18 Administrator assigns Analyst role | 200 | Assign a user role. |
| S1-19 | S1-19 Analyst user-list access denied | 403 | Security Analyst has no User Management access; pairs with the Auditor request to the same GET /users API. |
| S1-20 | S1-20 Administrator changes role to Auditor | 200 | Update an existing role assignment. |
| S1-21 | S1-21 Auditor retrieves all users | 200 | API 5 all-users retrieval, JSON users array, and Auditor read-only permission. |
| S1-22 | S1-22 Auditor views user role | 200 | Auditor can view user roles and their Service 1 permissions. |
| S1-23 | S1-23 Auditor role change denied | 403 | Auditor is read-only and cannot modify role assignments. |
| S1-24 | S1-24 Administrator removes elevated role | 200 | Remove an elevated assignment and restore Regular Employee/User. |
| S1-25 | S1-25 Employee deletion denied | 403 | API 4 unauthorized deletion; pairs with the next administrator request to the same disposable user ID. |
| S1-26 | S1-26 Administrator deletes disposable target | 200 | API 4 successful authorized deletion. |
| S1-27 | S1-27 Nonexistent username returns 404 | 404 | API 6 nonexistent-user retrieval and clear User not found response; reuse the deleted username rather than another synthetic missing-resource request. |

All endpoints include /Fatima-Bazzoun-Zeina. Folder order is 00 through 06:
setup; registration validation; authentication errors; profile updates;
existing-user retrieval; roles/permissions; deletion and missing-user lookup.

S1-19 (Analyst denied) and S1-21 (Auditor allowed) call the same GET /users API.
S1-14 (Employee denied) and S1-12 (Administrator allowed) target the same profile
update API/user. S1-25 and S1-26 target the same delete API/user with different
roles. These pairs provide the required insufficient-versus-correct-permission
evidence without repeating the entire pytest authorization matrix.

## Screenshot rules and database pauses

Show the exact request name, method, resolved URL, role authentication with
token value masked, request body when present, response status, response JSON,
and actual assertion results. Mask local passwords and JWT values. Do not
substitute expected JSON for actual responses.

- After S1-02/S1-04: show the two inserted User rows with public columns.
- After S1-03: show the primary employee last_login_at.
- Before S1-12: preserve the second user's initial row; after S1-12 show changed
  full_name/email/department. After S1-13 show the primary employee department.
- After S1-18, S1-20, and S1-24: show the primary employee role changing
  Employee -> Analyst -> Auditor -> Employee.
- After S1-25: confirm the deletion target remains.
- After S1-26: show the second row absent and the separate employee row present.
- Show the User schema with the password_hash column name when explaining
  hashing, but omit/mask password_hash values in record screenshots.
- Existing Asset.owner_id -> User.id schema can be referenced when explaining
  safe deletion; do not create or alter assets just for this collection.

Public database columns:
`id, full_name, username, email, department, role, account_status, created_at, last_login_at`.
Passwords/hashes are never returned by User APIs. Explain Werkzeug hashing and
JWT verification using the implementation and previously executed local tests.

## Per-request capture details

Every request below is part of the minimum evidence sequence, except that the
second registration is also necessary disposable setup. Its screenshot can
share the registration/database discussion. All preceding requests are
prerequisites unless a more specific variable/phase is stated.

### S1-01 Login administrator

- Service/API: Users and Identity Management; API 2 successful username/password login and JWT issuance.
- Exact folder/request: `00 - Setup and successful authentication / S1-01 Login administrator`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/login`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `message`, `access_token`, `role` (mask the token value).
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-01-login-administrator.png`.
- Figure caption: *Fatima Bazzoun Zeina — Login administrator.*
- Report explanation: API 2 successful username/password login and JWT issuance.

Exact saved request body:

```json
{
  "username": "{{admin_username}}",
  "password": "{{admin_password}}"
}
```

### S1-02 Register disposable employee

- Service/API: Users and Identity Management; API 1 registration, required fields, hashed storage explanation, independent email, and actual creation date.
- Exact folder/request: `00 - Setup and successful authentication / S1-02 Register disposable employee`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `201`.
- Expected response fields: `message`, `user_id`, `username`, `email`, `role`, `created_at`, `last_login_at`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show the newly inserted safe employee row; omit password_hash.
- Suggested filename: `S1-02-register-disposable-employee.png`.
- Figure caption: *Fatima Bazzoun Zeina — Register disposable employee.*
- Report explanation: API 1 registration, required fields, hashed storage explanation, independent email, and actual creation date.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 employee",
  "username": "{{employee_username}}",
  "email": "{{employee_email}}",
  "password": "{{employee_password}}",
  "department": "Service 1 Postman Test",
  "role": "Regular Employee/User"
}
```

### S1-03 Login employee using email

- Service/API: Users and Identity Management; API 2 email/password login; supplies the ordinary employee JWT for self-service evidence.
- Exact folder/request: `00 - Setup and successful authentication / S1-03 Login employee using email`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/login`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `message`, `access_token`, `role` (mask the token value).
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show last_login_at on the disposable employee row.
- Suggested filename: `S1-03-login-employee-using-email.png`.
- Figure caption: *Fatima Bazzoun Zeina — Login employee using email.*
- Report explanation: API 2 email/password login; supplies the ordinary employee JWT for self-service evidence.

Exact saved request body:

```json
{
  "email": "{{employee_email}}",
  "password": "{{employee_password}}"
}
```

### S1-04 Register disposable deletion target

- Service/API: Users and Identity Management; Disposable second user required for another-user authorization, uniqueness, and deletion evidence.
- Exact folder/request: `00 - Setup and successful authentication / S1-04 Register disposable deletion target`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `201`.
- Expected response fields: `message`, `user_id`, `username`, `email`, `role`, `created_at`, `last_login_at`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show both new disposable user rows before later mutations.
- Suggested filename: `S1-04-register-disposable-deletion-target.png`.
- Figure caption: *Fatima Bazzoun Zeina — Register disposable deletion target.*
- Report explanation: Disposable second user required for another-user authorization, uniqueness, and deletion evidence.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 other",
  "username": "{{other_username}}",
  "email": "{{other_email}}",
  "password": "{{other_password}}",
  "department": "Service 1 Postman Test",
  "role": "Regular Employee/User"
}
```

### S1-05 Reject duplicate username

- Service/API: Users and Identity Management; API 1 duplicate-username handling.
- Exact folder/request: `01 - Registration validation / S1-05 Reject duplicate username`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `409`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-05-reject-duplicate-username.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject duplicate username.*
- Report explanation: API 1 duplicate-username handling.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 employee",
  "username": "{{employee_username}}",
  "email": "s1.invalid.{{$guid}}@example.test",
  "password": "{{employee_password}}",
  "department": "Service 1 Postman Test",
  "role": "Regular Employee/User"
}
```

### S1-06 Reject missing required field

- Service/API: Users and Identity Management; Registration required-field validation and meaningful input errors.
- Exact folder/request: `01 - Registration validation / S1-06 Reject missing required field`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `400`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-06-reject-missing-required-field.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject missing required field.*
- Report explanation: Registration required-field validation and meaningful input errors.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 employee",
  "username": "s1_invalid_{{$guid}}",
  "email": "s1.invalid.{{$guid}}@example.test",
  "department": "Service 1 Postman Test",
  "role": "Regular Employee/User"
}
```

### S1-07 Reject invalid email

- Service/API: Users and Identity Management; Registration email-format validation.
- Exact folder/request: `01 - Registration validation / S1-07 Reject invalid email`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `400`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-07-reject-invalid-email.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject invalid email.*
- Report explanation: Registration email-format validation.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 employee",
  "username": "s1_invalid_{{$guid}}",
  "email": "not-an-email",
  "password": "{{employee_password}}",
  "department": "Service 1 Postman Test",
  "role": "Regular Employee/User"
}
```

### S1-08 Reject short password

- Service/API: Users and Identity Management; Registration password requirements; short is deliberately invalid, not a credential.
- Exact folder/request: `01 - Registration validation / S1-08 Reject short password`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `400`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-08-reject-short-password.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject short password.*
- Report explanation: Registration password requirements; short is deliberately invalid, not a credential.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 employee",
  "username": "s1_invalid_{{$guid}}",
  "email": "s1.invalid.{{$guid}}@example.test",
  "password": "short",
  "department": "Service 1 Postman Test",
  "role": "Regular Employee/User"
}
```

### S1-09 Reject public privileged role

- Service/API: Users and Identity Management; Self-registration cannot grant administrator privileges.
- Exact folder/request: `01 - Registration validation / S1-09 Reject public privileged role`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `403`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-09-reject-public-privileged-role.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject public privileged role.*
- Report explanation: Self-registration cannot grant administrator privileges.

Exact saved request body:

```json
{
  "full_name": "Disposable Service 1 employee",
  "username": "s1_invalid_{{$guid}}",
  "email": "s1.invalid.{{$guid}}@example.test",
  "password": "{{employee_password}}",
  "department": "Service 1 Postman Test",
  "role": "Security Administrator"
}
```

### S1-10 Reject incorrect password

- Service/API: Users and Identity Management; API 2 failed authentication with a generic Invalid credentials error.
- Exact folder/request: `02 - Authentication errors / S1-10 Reject incorrect password`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/login`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `401`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-10-reject-incorrect-password.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject incorrect password.*
- Report explanation: API 2 failed authentication with a generic Invalid credentials error.

Exact saved request body:

```json
{
  "username": "{{admin_username}}",
  "password": "incorrect-{{$guid}}"
}
```

### S1-11 Reject missing JWT

- Service/API: Users and Identity Management; Missing authentication information on a protected API.
- Exact folder/request: `02 - Authentication errors / S1-11 Reject missing JWT`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/users`
- Authentication: `No token`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `401`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-11-reject-missing-jwt.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject missing JWT.*
- Report explanation: Missing authentication information on a protected API.

Request body: none.

### S1-12 Administrator updates another user

- Service/API: Users and Identity Management; API 3 update name, email, and department with administrator permission.
- Exact folder/request: `03 - Update user information / S1-12 Administrator updates another user`
- Method/URL: `PUT {{base_url}}/Fatima-Bazzoun-Zeina/users/{{other_user_id}}`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `user` object with public profile fields and activity dates; profile update also returns `message`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show the disposable deletion-target row before and after the update.
- Suggested filename: `S1-12-administrator-updates-another-user.png`.
- Figure caption: *Fatima Bazzoun Zeina — Administrator updates another user.*
- Report explanation: API 3 update name, email, and department with administrator permission.

Exact saved request body:

```json
{
  "full_name": "Service 1 Updated Disposable User",
  "email": "{{unique_update_email}}",
  "department": "Service 1 Updated Department"
}
```

### S1-13 Employee updates own profile

- Service/API: Users and Identity Management; Employee self-service profile update.
- Exact folder/request: `03 - Update user information / S1-13 Employee updates own profile`
- Method/URL: `PUT {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}`
- Authentication: `{{employee_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `user` object with public profile fields and activity dates; profile update also returns `message`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show the employee department after the change.
- Suggested filename: `S1-13-employee-updates-own-profile.png`.
- Figure caption: *Fatima Bazzoun Zeina — Employee updates own profile.*
- Report explanation: Employee self-service profile update.

Exact saved request body:

```json
{
  "department": "Service 1 Employee Self Service"
}
```

### S1-14 Reject employee update of another user

- Service/API: Users and Identity Management; Same update API as the administrator request, denied when the employee targets another user.
- Exact folder/request: `03 - Update user information / S1-14 Reject employee update of another user`
- Method/URL: `PUT {{base_url}}/Fatima-Bazzoun-Zeina/users/{{other_user_id}}`
- Authentication: `{{employee_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `403`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-14-reject-employee-update-of-another-user.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject employee update of another user.*
- Report explanation: Same update API as the administrator request, denied when the employee targets another user.

Exact saved request body:

```json
{
  "department": "Unauthorized"
}
```

### S1-15 Reject duplicate email update

- Service/API: Users and Identity Management; Email uniqueness on API 3; other_email was captured from the successful administrator update.
- Exact folder/request: `03 - Update user information / S1-15 Reject duplicate email update`
- Method/URL: `PUT {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `409`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-15-reject-duplicate-email-update.png`.
- Figure caption: *Fatima Bazzoun Zeina — Reject duplicate email update.*
- Report explanation: Email uniqueness on API 3; other_email was captured from the successful administrator update.

Exact saved request body:

```json
{
  "email": "{{other_email}}"
}
```

### S1-16 Employee retrieves own username

- Service/API: Users and Identity Management; API 6 existing-user retrieval and employee own-profile access; explain the safe user response wrapper.
- Exact folder/request: `04 - Retrieve existing user / S1-16 Employee retrieves own username`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_username}}`
- Authentication: `{{employee_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `user` object with public profile fields and activity dates; profile update also returns `message`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-16-employee-retrieves-own-username.png`.
- Figure caption: *Fatima Bazzoun Zeina — Employee retrieves own username.*
- Report explanation: API 6 existing-user retrieval and employee own-profile access; explain the safe user response wrapper.

Request body: none.

### S1-17 Administrator views roles and permissions

- Service/API: Users and Identity Management; Administrator can view the four roles and their implemented Service 1 permissions.
- Exact folder/request: `05 - Roles and permissions / S1-17 Administrator views roles and permissions`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/roles`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `roles` array and `scope` describing Service 1.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-17-administrator-views-roles-and-permissions.png`.
- Figure caption: *Fatima Bazzoun Zeina — Administrator views roles and permissions.*
- Report explanation: Administrator can view the four roles and their implemented Service 1 permissions.

Request body: none.

### S1-18 Administrator assigns Analyst role

- Service/API: Users and Identity Management; Assign a user role.
- Exact folder/request: `05 - Roles and permissions / S1-18 Administrator assigns Analyst role`
- Method/URL: `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}/role`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `message`, `previous_role`, `user_id`, `role`, `permissions`, `scope`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show the disposable employee role changing to Security Analyst.
- Suggested filename: `S1-18-administrator-assigns-analyst-role.png`.
- Figure caption: *Fatima Bazzoun Zeina — Administrator assigns Analyst role.*
- Report explanation: Assign a user role.

Exact saved request body:

```json
{
  "role": "Security Analyst"
}
```

### S1-19 Analyst user-list access denied

- Service/API: Users and Identity Management; Security Analyst has no User Management access; pairs with the Auditor request to the same GET /users API.
- Exact folder/request: `05 - Roles and permissions / S1-19 Analyst user-list access denied`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/users`
- Authentication: `{{analyst_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `403`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-19-analyst-user-list-access-denied.png`.
- Figure caption: *Fatima Bazzoun Zeina — Analyst user-list access denied.*
- Report explanation: Security Analyst has no User Management access; pairs with the Auditor request to the same GET /users API.

Request body: none.

### S1-20 Administrator changes role to Auditor

- Service/API: Users and Identity Management; Update an existing role assignment.
- Exact folder/request: `05 - Roles and permissions / S1-20 Administrator changes role to Auditor`
- Method/URL: `PUT {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}/role`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `message`, `previous_role`, `user_id`, `role`, `permissions`, `scope`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show the same disposable employee role changing to Auditor.
- Suggested filename: `S1-20-administrator-changes-role-to-auditor.png`.
- Figure caption: *Fatima Bazzoun Zeina — Administrator changes role to Auditor.*
- Report explanation: Update an existing role assignment.

Exact saved request body:

```json
{
  "role": "Auditor"
}
```

### S1-21 Auditor retrieves all users

- Service/API: Users and Identity Management; API 5 all-users retrieval, JSON users array, and Auditor read-only permission.
- Exact folder/request: `05 - Roles and permissions / S1-21 Auditor retrieves all users`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/users`
- Authentication: `{{auditor_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `users` array of safe profiles, including roles/status and activity dates; no password hashes.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-21-auditor-retrieves-all-users.png`.
- Figure caption: *Fatima Bazzoun Zeina — Auditor retrieves all users.*
- Report explanation: API 5 all-users retrieval, JSON users array, and Auditor read-only permission.

Request body: none.

### S1-22 Auditor views user role

- Service/API: Users and Identity Management; Auditor can view user roles and their Service 1 permissions.
- Exact folder/request: `05 - Roles and permissions / S1-22 Auditor views user role`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}/role`
- Authentication: `{{auditor_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `user_id`, `role`, `permissions`, `scope`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-22-auditor-views-user-role.png`.
- Figure caption: *Fatima Bazzoun Zeina — Auditor views user role.*
- Report explanation: Auditor can view user roles and their Service 1 permissions.

Request body: none.

### S1-23 Auditor role change denied

- Service/API: Users and Identity Management; Auditor is read-only and cannot modify role assignments.
- Exact folder/request: `05 - Roles and permissions / S1-23 Auditor role change denied`
- Method/URL: `PUT {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}/role`
- Authentication: `{{auditor_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `403`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-23-auditor-role-change-denied.png`.
- Figure caption: *Fatima Bazzoun Zeina — Auditor role change denied.*
- Report explanation: Auditor is read-only and cannot modify role assignments.

Exact saved request body:

```json
{
  "role": "Security Administrator"
}
```

### S1-24 Administrator removes elevated role

- Service/API: Users and Identity Management; Remove an elevated assignment and restore Regular Employee/User.
- Exact folder/request: `05 - Roles and permissions / S1-24 Administrator removes elevated role`
- Method/URL: `DELETE {{base_url}}/Fatima-Bazzoun-Zeina/users/{{employee_user_id}}/role`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `message`, `previous_role`, `user_id`, `role`, `permissions`, `scope`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show the same employee role restored to Regular Employee/User.
- Suggested filename: `S1-24-administrator-removes-elevated-role.png`.
- Figure caption: *Fatima Bazzoun Zeina — Administrator removes elevated role.*
- Report explanation: Remove an elevated assignment and restore Regular Employee/User.

Request body: none.

### S1-25 Employee deletion denied

- Service/API: Users and Identity Management; API 4 unauthorized deletion; pairs with the next administrator request to the same disposable user ID.
- Exact folder/request: `06 - Delete and retrieve missing user / S1-25 Employee deletion denied`
- Method/URL: `DELETE {{base_url}}/Fatima-Bazzoun-Zeina/users/{{other_user_id}}`
- Authentication: `{{employee_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `403`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: The deletion-target row remains present.
- Suggested filename: `S1-25-employee-deletion-denied.png`.
- Figure caption: *Fatima Bazzoun Zeina — Employee deletion denied.*
- Report explanation: API 4 unauthorized deletion; pairs with the next administrator request to the same disposable user ID.

Request body: none.

### S1-26 Administrator deletes disposable target

- Service/API: Users and Identity Management; API 4 successful authorized deletion.
- Exact folder/request: `06 - Delete and retrieve missing user / S1-26 Administrator deletes disposable target`
- Method/URL: `DELETE {{base_url}}/Fatima-Bazzoun-Zeina/users/{{other_user_id}}`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `200`.
- Expected response fields: `message` and deleted `user_id`.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: Show deletion-target row absent afterward; the separate employee account remains.
- Suggested filename: `S1-26-administrator-deletes-disposable-target.png`.
- Figure caption: *Fatima Bazzoun Zeina — Administrator deletes disposable target.*
- Report explanation: API 4 successful authorized deletion.

Request body: none.

### S1-27 Nonexistent username returns 404

- Service/API: Users and Identity Management; API 6 nonexistent-user retrieval and clear User not found response; reuse the deleted username rather than another synthetic missing-resource request.
- Exact folder/request: `06 - Delete and retrieve missing user / S1-27 Nonexistent username returns 404`
- Method/URL: `GET {{base_url}}/Fatima-Bazzoun-Zeina/users/{{other_username}}`
- Authentication: `{{admin_token}}`.
- Prerequisites/variables: run earlier requests in order; placeholders are resolved from the selected local environment. Role phases must match S1-18/S1-20/S1-24.
- Expected HTTP: `404`.
- Expected response fields: `error` with a meaningful message; no success or credential fields.
- Visible evidence: method/URL, correct masked role authentication, body if applicable, actual response status/body, and actual assertions.
- Database evidence: None.
- Suggested filename: `S1-27-nonexistent-username-returns-404.png`.
- Figure caption: *Fatima Bazzoun Zeina — Nonexistent username returns 404.*
- Report explanation: API 6 nonexistent-user retrieval and clear User not found response; reuse the deleted username rather than another synthetic missing-resource request.

Request body: none.

## Cases intentionally left to local automated verification

The 445 passing tests already cover exhaustive endpoint/role/status matrices,
expired/malformed/wrong-signature/refresh JWTs, malformed JSON and repeated
boundary cases, final-administrator/concurrency safeguards, ownership/history
references, migration rollback, and deleted-ID token reuse. Those repetitive
scenarios are not additional manual screenshot requests.

The assignment requires rejection of inactive/suspended accounts, which is
covered by that automated verification. Its explicit login screenshot evidence
is a successful login and incorrect-credential failure, both included here.
No account-status mutation API exists; this collection neither invents one nor
requires manual live database edits.

Automatic audit logging remains dependent on unfinished Service 5. Do not
claim audit logs or screenshots for that integration.

## Future batch and Git handoff policy

For every later service, prepare only its concise, implemented-service
collection: necessary setup plus each distinct explicit evidence requirement.
Keep exhaustive edge cases in local pytest rather than multiplying screenshots.

Pytest files are local development/verification material. Do not stage or commit
tests/, test_*.py, pytest caches, coverage outputs, or test-generated files.
Preserve existing pytest files and earlier Git history, including tests already
tracked by the previously approved commit. Do not untrack or delete them as part
of this collection change.

Use explicit file staging only after the student reviews the proposed scope.
Never use git add . or git add -A. Continue excluding assignment documents,
virtual environments, .env, credentials, JWTs, databases, backups, screenshots,
and unrelated artifacts. No staging, commit, or push is authorized by this
handoff. The student executes Postman and captures genuine screenshots before
separate commit approval.
