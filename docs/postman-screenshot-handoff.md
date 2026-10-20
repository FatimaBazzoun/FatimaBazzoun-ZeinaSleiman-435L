# Postman Screenshot and Report Handoff

This is a capture plan, not evidence of execution. Run each request against the
student's local Flask server, verify the displayed status and response, then
take the listed screenshot. Do not capture actual passwords or JWT values.
Postman headers may show `Authorization: Bearer <masked>`; that is sufficient.

## Reusable workflow for every completed service or API batch

1. Inspect the route map and code before adding a request. Record only routes
   that actually exist.
2. Add a Postman Collection v2.1 JSON file and a blank local-example
   environment. Use `{{base_url}}`, a student prefix variable, role tokens,
   and captured resource IDs; never export real credentials or tokens.
3. Put setup/login/create requests before dependent requests. Capture new IDs
   and tokens in post-response tests rather than copying them manually.
4. Add assertions for success, validation, missing-resource, authentication,
   authorization, and relationship behavior that the service actually supports.
5. Run isolated automated tests first. Treat a collection as unverified until
   it is actually sent to the running local service.
6. For a screenshot, show Postman's request method, fully resolved URL,
   relevant headers/auth type, request body where applicable, status code, and
   JSON response. Keep secrets masked.
7. Capture the database only after the matching API execution. Show public
   fields and relationships, never password hashes. For a delete, show the
   target record before and its absence after, or the retained history when
   applicable.
8. Add the figure caption and the short report note below the screenshot while
   the purpose remains clear. Use the student's full name in every caption.
9. Commit only reviewed, genuine implementation, test, collection, and
   documentation changes. Each team member should commit their own service
   work from their own Git identity.

## Local setup before any capture

- Start the backend from the repository root with the project's virtual
  environment and a locally configured `JWT_SECRET_KEY`.
- In Postman Desktop, import the matching collection and its matching local
  example environment from `postman/imports/`.
- Select the imported environment. Fill only `admin_username/admin_password`,
  `analyst_username/analyst_password`, and `auditor_username/auditor_password`
  with known active local test accounts. Do not export the filled environment.
- Run the collection's `00 - Setup...` folder in sequence. It creates disposable
  regular-user and asset data, captures JWTs, and captures IDs.
- Resolve any real account credentials through the project team. The exported
  files intentionally do not contain passwords, tokens, or hidden default
  accounts.

### Database evidence rule

For User screenshots, show the `user` table row with `id`, `full_name`,
`username`, `email`, `department`, `role`, and `account_status`. Do **not** show
`password_hash`. For Asset screenshots, show the `asset` row with its ID,
ownership (`owner_id`), operating system, location, criticality, and status.
For history evidence, show matching `asset_history` rows with `asset_id`,
`action`, `timestamp`, `user_id`, and `changes`. A schema screenshot must show
the `Asset.owner_id -> User.id` foreign-key relationship once for the final
database-design section.

### Login troubleshooting before Postman capture

Do not test login by pasting the URL into a browser address bar. A browser sends
`GET`, while login is `POST /Fatima-Bazzoun-Zeina/users/login`. The existing
`GET /Fatima-Bazzoun-Zeina/users/<username>` route also matches the word
`login`; because that lookup is protected, a browser navigation receives
`401 {"error":"Authentication required"}`. This does not mean the login URL
is invalid or that an administrator JWT is required for login.

In Postman, choose `POST`, omit `utm_source` and authorization, set
`Content-Type: application/json`, and send either:

```json
{
  "username": "your_active_administrator_username",
  "password": "your_local_password"
}
```

Or replace `username` with `email`. A correctly shaped but empty POST returns
`400 Username/email and password required`; a valid active account with the
correct password returns `200` and a JWT; invalid credentials or an inactive/
suspended account returns `401 Invalid credentials`.

## Service 1 — Users and Identity Management

Collection: `postman/imports/User-Management.postman_collection.json`
Environment: `postman/imports/User-Management.local.example.postman_environment.json`

| ID | Folder / request | Method and endpoint | Role, prerequisites, body or variables | Expected status and response | Must be visible / database evidence | Suggested filename, caption, and report note |
| --- | --- | --- | --- | --- | --- | --- |
| UM-01 | `00 - Setup and authentication / Register disposable employee` | `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/register` | No token. Run first. The saved body contains generated `employee_username`, `employee_email`, `employee_password`, department, and `Regular Employee/User`. | `201`; `message`, `user_id`, `username`, `email`, `role`. | Body and the generated user ID/role. Then show the new safe columns in `user`; no hash. | `UM-01-register-disposable-user.png` — *Figure UM-01. Fatima Bazzoun Zeina - User registration API creates a disposable Regular Employee account.* Report: Required fields are validated and the password is hashed before storage. |
| UM-02 | `01 - Registration validation / Duplicate username is rejected` | `POST .../users/register` | No token; run after UM-01. Reuses `{{employee_username}}`. | `409`; `error: Username already exists`. | Full request body, `409`, and error JSON. No DB insert should appear. | `UM-02-duplicate-username.png` — *Figure UM-02. Fatima Bazzoun Zeina - User registration rejects a duplicate username.* Report: Username uniqueness is enforced before creating an account. |
| UM-03 | `01 - Registration validation / Invalid email is rejected` | `POST .../users/register` | No token; body uses `not-an-email`. | `400`; `error: Invalid email format`. | Invalid email body, `400`, error JSON. | `UM-03-invalid-email-registration.png` — *Figure UM-03. Fatima Bazzoun Zeina - User registration validates email format.* Report: Malformed email input is rejected before database insertion. |
| UM-04 | `01 - Registration validation / Missing registration field is rejected` | `POST .../users/register` | No token; password is omitted. | `400`; error identifies password as missing/invalid. | Body without password, `400`, response. | `UM-04-missing-registration-field.png` — *Figure UM-04. Fatima Bazzoun Zeina - User registration rejects a missing required field.* Report: The API requires all account fields. |
| UM-05 | `01 - Registration validation / Public privileged registration is forbidden` | `POST .../users/register` | No token; role is `Security Administrator`. | `403`; `Administrator authorization required`. | Body role, no authorization header, `403`. | `UM-05-public-privilege-escalation-denied.png` — *Figure UM-05. Fatima Bazzoun Zeina - Public registration cannot assign an administrator role.* Report: Self-registration is restricted to Regular Employee/User. |
| UM-06 | `00 - Setup and authentication / Login administrator` | `POST .../users/login` | Fill active admin local credentials. | `200`; `message`, `access_token`, `role: Security Administrator`. | Request uses username/password variables (mask resolved password), `200`, token field (mask value), role. | `UM-06-admin-login.png` — *Figure UM-06. Fatima Bazzoun Zeina - Security Administrator authentication returns a JWT.* Report: The login API verifies the stored password hash and returns an eight-hour JWT. |
| UM-07 | `00 - Setup and authentication / Failed login with incorrect password` | `POST .../users/login` | Existing `{{admin_username}}`; deliberately incorrect non-secret password text. | `401`; `error: Invalid credentials`. | Body, `401`, generic error. | `UM-07-failed-login.png` — *Figure UM-07. Fatima Bazzoun Zeina - User login rejects incorrect credentials.* Report: The generic response avoids revealing whether an identifier exists. |
| UM-08 | `00 - Setup and authentication / Login disposable employee` | `POST .../users/login` | Run after UM-01. Captures `employee_token`. | `200`; JWT and `Regular Employee/User`. | `200`, role, masked JWT. | `UM-08-employee-login.png` — *Figure UM-08. Fatima Bazzoun Zeina - Regular Employee authentication obtains a JWT for permitted self-service operations.* Report: The token identity is used by protected APIs. |
| UM-09 | `02 - Update User Information / Administrator updates disposable employee` | `PUT .../users/{{employee_user_id}}` | Admin token. Run after UM-01 and admin login. Body updates full name, generated unique email, department. | `200`; `message`, safe `user` object with changed fields. | Admin bearer auth, body, `200`, returned user without hash. Show the corresponding changed database row after it. | `UM-09-admin-update-user.png` — *Figure UM-09. Fatima Bazzoun Zeina - Security Administrator updates permitted user profile fields.* Report: Only full name, email, and department are writable through this endpoint. |
| UM-10 | `02 - Update User Information / Employee updates own department` | `PUT .../users/{{employee_user_id}}` | Employee token; run after UM-08. Body: `department`. | `200`; safe user object with changed department. | Employee role/token, body, `200`, response. | `UM-10-employee-self-update.png` — *Figure UM-10. Fatima Bazzoun Zeina - Regular Employee updates their own permitted profile field.* Report: Identity in the JWT must match the path user ID. |
| UM-11 | `02 - Update User Information / Employee cannot update another user` | `PUT .../users/{{other_user_id}}` | Employee token; run after the deletion target is created. Body: `department`. | `403`; own-profile-only error. | Different path ID, employee token, `403`, error. | `UM-11-employee-other-update-denied.png` — *Figure UM-11. Fatima Bazzoun Zeina - Regular Employee is denied an update to another user account.* Report: The authorization check compares JWT user ID with route user ID. |
| UM-12 | `02 - Update User Information / Duplicate email update is rejected` | `PUT .../users/{{employee_user_id}}` | Admin token. Body sets `email` to `{{other_email}}`. | `409`; `Email already registered`. | Body and `409`; both users remain in database unchanged by the rejected request. | `UM-12-duplicate-email-update.png` — *Figure UM-12. Fatima Bazzoun Zeina - User update rejects a duplicate email address.* Report: Email uniqueness is enforced on updates. |
| UM-13 | `02 - Update User Information / Invalid email update is rejected` | `PUT .../users/{{employee_user_id}}` | Admin token; body: `invalid-email`. | `400`; `Invalid email`. | Body, `400`, error. | `UM-13-invalid-email-update.png` — *Figure UM-13. Fatima Bazzoun Zeina - User update validates email syntax.* Report: Invalid profile data is not saved. |
| UM-14 | `02 - Update User Information / Role change through profile API is rejected` | `PUT .../users/{{employee_user_id}}` | Admin token; body contains `role`. | `400`; only profile fields may be updated. | Body with forbidden field, `400`, error. | `UM-14-role-field-rejected.png` — *Figure UM-14. Fatima Bazzoun Zeina - User profile update rejects role changes.* Report: The endpoint prevents role, password, and username escalation. |
| UM-15 | `03 - Retrieve Users and authorization / Administrator retrieves all users` | `GET .../users` | Admin token. | `200`; `{ "users": [safe user objects] }`. | Bearer auth, `200`, array fields with no `password_hash`. | `UM-15-admin-list-users.png` — *Figure UM-15. Fatima Bazzoun Zeina - Security Administrator retrieves all users.* Report: The response wraps public user representations in the `users` array. |
| UM-16 | `03 - Retrieve Users and authorization / Auditor retrieves all users` | `GET .../users` | Auditor token, after auditor login. | `200`; users array. | Auditor token/role, `200`, safe fields. | `UM-16-auditor-list-users.png` — *Figure UM-16. Fatima Bazzoun Zeina - Auditor retrieves users with read-only access.* Report: Auditors can read but cannot modify User Management data. |
| UM-17 | `03 - Retrieve Users and authorization / Analyst cannot retrieve all users` | `GET .../users` | Analyst token. | `403`; insufficient-permissions error. | Analyst token, `403`, error JSON. | `UM-17-analyst-list-users-denied.png` — *Figure UM-17. Fatima Bazzoun Zeina - Security Analyst is denied User Management list access.* Report: Analysts have no User Management permissions. |
| UM-18 | `03 - Retrieve Users and authorization / Missing JWT is rejected for user list` | `GET .../users` | No auth. | `401`; `Authentication required`. | No authorization header, `401`, response. | `UM-18-user-list-missing-jwt.png` — *Figure UM-18. Fatima Bazzoun Zeina - Protected user retrieval rejects a missing JWT.* Report: Authentication is enforced before role authorization. |
| UM-19 | `03 - Retrieve Users and authorization / Administrator retrieves existing user by username` | `GET .../users/{{employee_username}}` | Admin token; UM-01 complete. | `200`; `{ "user": safe user object }`. | URL variable resolved to existing user, `200`, public fields/no hash. | `UM-19-get-existing-user.png` — *Figure UM-19. Fatima Bazzoun Zeina - Security Administrator retrieves an existing user by username.* Report: Lookup is case-insensitive and returns a safe serializer output. |
| UM-20 | `03 - Retrieve Users and authorization / Employee retrieves own user by username` | `GET .../users/{{employee_username}}` | Employee token. | `200`; own safe user object. | Employee token and matching username, `200`. | `UM-20-employee-get-own-user.png` — *Figure UM-20. Fatima Bazzoun Zeina - Regular Employee retrieves their own user profile.* Report: Regular users can read only their own account. |
| UM-21 | `03 - Retrieve Users and authorization / Employee cannot retrieve administrator account` | `GET .../users/{{admin_username}}` | Employee token. | `403`; own-profile-only error. | Different username and employee token, `403`. | `UM-21-employee-get-other-denied.png` — *Figure UM-21. Fatima Bazzoun Zeina - Regular Employee is denied access to another user profile.* Report: Self-service access is constrained by the token identity. |
| UM-22 | `03 - Retrieve Users and authorization / Analyst cannot retrieve a user by username` | `GET .../users/{{employee_username}}` | Analyst token. | `403`; insufficient-permissions error. | Analyst token, `403`, error. | `UM-22-analyst-get-user-denied.png` — *Figure UM-22. Fatima Bazzoun Zeina - Security Analyst is denied user detail access.* Report: User Management has no analyst read permission. |
| UM-23 | `03 - Retrieve Users and authorization / Nonexistent username returns 404` | `GET .../users/{{nonexistent_username}}` | Admin token. | `404`; `User not found`. | Resolved unlikely username, `404`, error. | `UM-23-user-not-found.png` — *Figure UM-23. Fatima Bazzoun Zeina - User lookup handles a nonexistent username.* Report: Missing resources return a clear `404` response. |
| UM-24 | `04 - Delete User / Employee cannot delete a user` | `DELETE .../users/{{other_user_id}}` | Employee token; target created by setup. | `403`; insufficient-permissions error. | Employee auth, target ID, `403`, error. | `UM-24-employee-delete-denied.png` — *Figure UM-24. Fatima Bazzoun Zeina - Regular Employee is denied user deletion.* Report: Only Security Administrators may delete accounts. |
| UM-25 | `04 - Delete User / Administrator deletes unreferenced disposable user` | `DELETE .../users/{{other_user_id}}` | Admin token. Target must be disposable and have no `asset.owner_id` reference. | `200`; message and deleted user ID. | Admin auth, `200`, ID. Show `user` row absent afterward; do not target a real team account. | `UM-25-admin-delete-user.png` — *Figure UM-25. Fatima Bazzoun Zeina - Security Administrator deletes an unreferenced disposable user.* Report: Deletion is blocked when owned assets or protected administrator safeguards apply. |
| UM-26 | `04 - Delete User / Deleting missing user returns 404` | `DELETE .../users/{{nonexistent_user_id}}` | Admin token. | `404`; `User not found`. | `404` and response JSON. | `UM-26-delete-user-not-found.png` — *Figure UM-26. Fatima Bazzoun Zeina - User deletion handles a nonexistent user ID.* Report: Resource lookup occurs after administrator authorization. |
| UM-27 | `05 - Optional account-status test / Inactive or suspended account login is rejected` | `POST .../users/login` | Only if team safely prepares a disposable inactive/suspended account and fills local variables. | `401`; `Invalid credentials`. | Status-specific account credentials must remain masked, `401`, generic error. | `UM-27-inactive-login-denied.png` — *Figure UM-27. Fatima Bazzoun Zeina - Login rejects an inactive or suspended account.* Report: Login requires account status `Active`. |

## Service 2 — Asset Management

Collection: `postman/imports/Asset-Management.postman_collection.json`
Environment: `postman/imports/Asset-Management.local.example.postman_environment.json`

| ID | Folder / request | Method and endpoint | Role, prerequisites, body or variables | Expected status and response | Must be visible / database evidence | Suggested filename, caption, and report note |
| --- | --- | --- | --- | --- | --- | --- |
| AM-01 | `00 - Setup role tokens and disposable data / Login administrator` | `POST {{base_url}}/Fatima-Bazzoun-Zeina/users/login` | Fill active admin local credentials. | `200`; JWT and `Security Administrator`. | Masked password/JWT, role and `200`. | `AM-01-admin-login.png` — *Figure AM-01. Fatima Bazzoun Zeina - Security Administrator authentication for Asset Management.* Report: Asset authorization uses the JWT identity and role. |
| AM-02 | `00 - Setup role tokens and disposable data / Login analyst` | `POST .../users/login` | Fill active analyst local credentials. | `200`; analyst JWT. | Role and token field masked. | `AM-02-analyst-login.png` — *Figure AM-02. Fatima Bazzoun Zeina - Security Analyst authentication for Asset Management.* Report: Analysts receive only the documented asset read/search permissions. |
| AM-03 | `00 - Setup role tokens and disposable data / Login auditor` | `POST .../users/login` | Fill active auditor local credentials. | `200`; auditor JWT. | Role and masked token. | `AM-03-auditor-login.png` — *Figure AM-03. Fatima Bazzoun Zeina - Auditor authentication for Asset Management.* Report: Auditors receive read-only asset access. |
| AM-04 | `00 - Setup role tokens and disposable data / Register disposable employee` | `POST .../users/register` | No token; generated safe user data. | `201`; disposable user ID. | Body, `201`, ID. Optional safe `user` DB row. | `AM-04-create-asset-test-employee.png` — *Figure AM-04. Fatima Bazzoun Zeina - Disposable employee setup for Asset Management authorization tests.* Report: This account is used only to demonstrate denied asset access. |
| AM-05 | `00 - Setup role tokens and disposable data / Resolve administrator owner relationship` | `GET .../users/{{admin_username}}` | Admin token. | `200`; safe user with `id`; script captures `owner_id` and `owner_name`. | `200`, owner ID/name; no password hash. | `AM-05-resolve-asset-owner.png` — *Figure AM-05. Fatima Bazzoun Zeina - Asset ownership prerequisite resolves a valid User relationship.* Report: `owner_id` references an existing `User.id`. |
| AM-06 | `00 - Setup role tokens and disposable data / Create primary disposable asset` | `POST .../assets` | Admin token. Body includes generated name, `Server`, `198.51.100.80`, OS, department, `owner_id`, location, High, Active. | `201`; `message`, `asset_id`, full `asset`. | All body fields, `201`, `owner_id`, OS, location. Show the matching `asset` row after it. | `AM-06-create-primary-asset.png` — *Figure AM-06. Fatima Bazzoun Zeina - Security Administrator creates a primary organizational asset.* Report: Criticality is stored as an allowed string value and ownership is a validated User relationship. |
| AM-07 | `00 - Setup role tokens and disposable data / Create secondary disposable asset` | `POST .../assets` | Admin token; setup captures a separate ID. | `201`; full asset. | Body, `201`, asset ID. Show both AM-06 and AM-07 rows together in `asset`. | `AM-07-create-secondary-asset.png` — *Figure AM-07. Fatima Bazzoun Zeina - Security Administrator creates a second asset for search and deletion evidence.* Report: Multiple inserted assets allow meaningful search and deletion testing. |
| AM-08 | `01 - Create validation and authorization / Missing required fields are rejected` | `POST .../assets` | Admin token; body contains only `name`. | `400`; missing-fields error. | Body, `400`, error JSON. No row is inserted. | `AM-08-missing-asset-fields.png` — *Figure AM-08. Fatima Bazzoun Zeina - Asset creation rejects missing required fields.* Report: Asset name, type, IP, department, owner, and criticality are required on creation. |
| AM-09 | `01 - Create validation and authorization / Invalid asset type is rejected` | `POST .../assets` | Admin token; `asset_type: Router`. | `400`; `Invalid asset_type`. | Invalid type, `400`, error. | `AM-09-invalid-asset-type.png` — *Figure AM-09. Fatima Bazzoun Zeina - Asset creation validates the supported asset type list.* Report: Only the assignment-supported types are accepted. |
| AM-10 | `01 - Create validation and authorization / Invalid IP address is rejected` | `POST .../assets` | Admin token; `ip_address: not-an-ip`. | `400`; `Invalid IP address`. | Body, `400`, error. | `AM-10-invalid-asset-ip.png` — *Figure AM-10. Fatima Bazzoun Zeina - Asset creation rejects an invalid IP address.* Report: IP input is parsed rather than stored as arbitrary text. |
| AM-11 | `01 - Create validation and authorization / Invalid criticality is rejected` | `POST .../assets` | Admin token; `criticality: Urgent`. | `400`; `Invalid criticality`. | Body, `400`, error. | `AM-11-invalid-criticality.png` — *Figure AM-11. Fatima Bazzoun Zeina - Asset creation validates criticality values.* Report: Valid values are Low, Medium, High, and Critical. |
| AM-12 | `01 - Create validation and authorization / Invalid status is rejected` | `POST .../assets` | Admin token; `status: Retired`. | `400`; `Invalid status`. | Body, `400`, error. | `AM-12-invalid-status.png` — *Figure AM-12. Fatima Bazzoun Zeina - Asset creation validates asset status.* Report: Valid status values are Active, Inactive, and Under Maintenance. |
| AM-13 | `01 - Create validation and authorization / Unverified owner relationship is rejected` | `POST .../assets` | Admin token; `owner_id: 999999`. | `400`; `Owner user not found`. | Owner ID, `400`, error. No foreign-key violation or row insert. | `AM-13-invalid-owner-relationship.png` — *Figure AM-13. Fatima Bazzoun Zeina - Asset creation rejects an invalid owner relationship.* Report: Ownership is resolved to a real user before persistence. |
| AM-14 | `02 - Retrieve, update, history, and search / Retrieve primary asset before update` | `GET .../assets/{{asset_id}}` | Admin token; AM-06 complete. | `200`; raw asset object, status `Active`. | `200` full object before update. | `AM-14-asset-before-update.png` — *Figure AM-14. Fatima Bazzoun Zeina - Asset retrieval shows the primary asset before update.* Report: This is the before state for the update evidence. |
| AM-15 | `02 - Retrieve, update, history, and search / Administrator updates primary asset` | `PUT .../assets/{{asset_id}}` | Admin token; body changes department, OS, location, criticality, and status. | `200`; `asset_id`, updated `asset`. | Body and `200`; Critical and Under Maintenance fields. Show updated database row after it. | `AM-15-update-primary-asset.png` — *Figure AM-15. Fatima Bazzoun Zeina - Security Administrator updates primary asset information.* Report: The API validates each changed field and records a before/after history entry. |
| AM-16 | `02 - Retrieve, update, history, and search / Invalid update status is rejected` | `PUT .../assets/{{asset_id}}` | Admin token; body `status: Retired`. | `400`; `Invalid status`. | Body, `400`, error. | `AM-16-invalid-asset-update.png` — *Figure AM-16. Fatima Bazzoun Zeina - Asset update rejects an invalid status.* Report: Update requests use the same allowed status values as creation. |
| AM-17 | `02 - Retrieve, update, history, and search / View primary asset history` | `GET .../assets/{{asset_id}}/history` | Admin token. | `200`; `asset_id`, `history` entries including `created` and `updated`. | Actor user ID, timestamps, action values, and changed fields. Show matching `asset_history` rows. | `AM-17-primary-asset-history.png` — *Figure AM-17. Fatima Bazzoun Zeina - Administrator retrieves creation and update history for an asset.* Report: History records action, timestamp, authenticated user ID, and relevant changes. |
| AM-18 | `02 - Retrieve, update, history, and search / Retrieve all assets as auditor` | `GET .../assets` | Auditor token. | `200`; raw array of full asset objects. | Auditor auth, `200`, multiple assets, criticality and status. | `AM-18-auditor-list-assets.png` — *Figure AM-18. Fatima Bazzoun Zeina - Auditor retrieves all registered assets.* Report: The all-assets response is a JSON array of complete asset objects. |
| AM-19 | `02 - Retrieve, update, history, and search / Analyst retrieves specific asset` | `GET .../assets/{{asset_id}}` | Analyst token. | `200`; asset object. | Analyst token, resolved asset ID, `200`. | `AM-19-analyst-get-asset.png` — *Figure AM-19. Fatima Bazzoun Zeina - Security Analyst retrieves a specific asset.* Report: Analysts may retrieve a specific asset but cannot create, update, or delete it. |
| AM-20 | `02 - Retrieve, update, history, and search / Nonexistent asset returns 404` | `GET .../assets/{{nonexistent_asset_id}}` | Admin token. | `404`; `Asset not found`. | `404`, error JSON. | `AM-20-asset-not-found.png` — *Figure AM-20. Fatima Bazzoun Zeina - Asset retrieval handles an invalid asset ID.* Report: Missing resources return a clear `404` response. |
| AM-21 | `02 - Retrieve, update, history, and search / Search by name` | `GET .../assets/search?name={{primary_asset_name}}` | Admin token. | `200`; array containing primary asset. | URL query and matching array item. | `AM-21-search-assets-name.png` — *Figure AM-21. Fatima Bazzoun Zeina - Asset search filters by name.* Report: Name uses a case-insensitive partial match. |
| AM-22 | `02 - Retrieve, update, history, and search / Search by type` | `GET .../assets/search?asset_type=Server` | Analyst token. | `200`; array includes primary Server. | Query, analyst token, matching asset. | `AM-22-search-assets-type.png` — *Figure AM-22. Fatima Bazzoun Zeina - Asset search filters by type.* Report: Analysts are allowed to search assets. |
| AM-23 | `02 - Retrieve, update, history, and search / Search by IP address` | `GET .../assets/search?ip_address={{primary_asset_ip}}` | Auditor token. | `200`; array includes primary asset. | Query and matching exact IP. | `AM-23-search-assets-ip.png` — *Figure AM-23. Fatima Bazzoun Zeina - Asset search filters by IP address.* Report: The IP filter uses a validated canonical address. |
| AM-24 | `02 - Retrieve, update, history, and search / Search by department` | `GET .../assets/search?department=Postman%20Updated%20Department` | Admin token. | `200`; array includes primary asset. | Query and returned updated department. | `AM-24-search-assets-department.png` — *Figure AM-24. Fatima Bazzoun Zeina - Asset search filters by department.* Report: Department is a text attribute until a Department service/table is implemented. |
| AM-25 | `02 - Retrieve, update, history, and search / Search by criticality` | `GET .../assets/search?criticality=Critical` | Admin token. | `200`; array includes updated primary asset. | Query and returned Critical item. | `AM-25-search-assets-criticality.png` — *Figure AM-25. Fatima Bazzoun Zeina - Asset search filters by criticality.* Report: Criticality is constrained to the assignment-approved values. |
| AM-26 | `03 - Authorization, deletion, and retained history / Employee cannot retrieve asset` | `GET .../assets/{{asset_id}}` | Disposable employee token. | `403`; insufficient-permissions error. | Employee auth, `403`, error. | `AM-26-employee-get-asset-denied.png` — *Figure AM-26. Fatima Bazzoun Zeina - Regular Employee is denied organizational asset access.* Report: Regular users have no Asset Management permission. |
| AM-27 | `03 - Authorization, deletion, and retained history / Missing JWT is rejected for all-assets request` | `GET .../assets` | No auth. | `401`; `Authentication required`. | No authorization header, `401`, response. | `AM-27-assets-missing-jwt.png` — *Figure AM-27. Fatima Bazzoun Zeina - Asset retrieval rejects a missing JWT.* Report: Authentication is checked before role authorization. |
| AM-28 | `03 - Authorization, deletion, and retained history / Employee cannot delete secondary asset` | `DELETE .../assets/{{secondary_asset_id}}` | Disposable employee token. | `403`; insufficient-permissions error. | Employee auth, secondary asset ID, `403`. | `AM-28-employee-delete-asset-denied.png` — *Figure AM-28. Fatima Bazzoun Zeina - Regular Employee is denied asset deletion.* Report: Asset deletion is administrator-only. |
| AM-29 | `03 - Authorization, deletion, and retained history / Administrator deletes secondary disposable asset` | `DELETE .../assets/{{secondary_asset_id}}` | Admin token; only the generated secondary asset. | `200`; message and deleted `asset_id`. | Admin auth, `200`, ID. Show secondary `asset` row absent afterward. | `AM-29-admin-delete-secondary-asset.png` — *Figure AM-29. Fatima Bazzoun Zeina - Security Administrator deletes a disposable asset.* Report: Deletion does not cascade into asset-history evidence. |
| AM-30 | `03 - Authorization, deletion, and retained history / View deleted asset history` | `GET .../assets/{{secondary_asset_id}}/history` | Admin token; run after AM-29. | `200`; history includes `created` and `deleted`. | `200`, deleted asset ID, history actions/timestamps/user IDs. Show retained `asset_history` records. | `AM-30-deleted-asset-history.png` — *Figure AM-30. Fatima Bazzoun Zeina - Administrator retrieves retained history after asset deletion.* Report: History intentionally has no cascading asset foreign key so deletion evidence remains available. |
| AM-31 | `03 - Authorization, deletion, and retained history / Auditor cannot view asset history` | `GET .../assets/{{asset_id}}/history` | Auditor token. | `403`; insufficient-permissions error. | Auditor auth, `403`, error. | `AM-31-auditor-history-denied.png` — *Figure AM-31. Fatima Bazzoun Zeina - Auditor is denied administrator-only asset history access.* Report: Asset history is restricted to Security Administrators. |

## Current gaps that must not be hidden in the report

- The User service stores roles and enforces the documented permissions for its
  current APIs, but dedicated role-assignment, role-removal, and
  roles/permissions viewing endpoints do not yet exist.
- `created_date` and `last_login_date` are listed by the assignment but are not
  currently maintained through the mapped `User` model/APIs.
- Asset ownership is implemented through `Asset.owner_id -> User.id`. There is
  no Department, Incident, or Vulnerability table in this repository yet, so
  those relationships cannot be demonstrated honestly at this stage.
- Incident Management has no route/model implementation in the current source;
  do not import or capture an Incident collection until the owning teammate
  supplies a tested implementation.
- No request in this handoff has been run against the live project database as
  part of this documentation task. The listed statuses are expected contract
  outcomes, not claimed Postman results.
