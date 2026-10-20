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
9. Commit only reviewed, genuine implementation, collection, and documentation
   changes after explicit approval. Pytest files/results stay local: never stage
   tests/, test_*.py, caches, coverage, or test-generated files. Preserve existing
   files and Git history. Each member should commit their own service work.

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

The current Service 1 collection, prerequisite order, request names, and
screenshot IDs are documented in
[the dedicated User Management handoff](user-management-postman-handoff.md).
Use that handoff for the completed Service 1 batch; it supersedes the older
User request names formerly listed here. Use the prepared private environment
under instance/postman/ for the locally provisioned administrator. The
concise 27-request sequence uses two disposable employee accounts
and cycles the primary employee through Analyst/Auditor/Employee roles.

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

- Service 1 role management and activity dates are implemented. Automatic
  login/user/role/permission-violation audit logging remains dependent on the
  unfinished Security Audit Logging Service 5.
- Asset ownership is implemented through `Asset.owner_id -> User.id`. There is
  no Department, Incident, or Vulnerability table in this repository yet, so
  those relationships cannot be demonstrated honestly at this stage.
- Incident Management has no route/model implementation in the current source;
  do not import or capture an Incident collection until the owning teammate
  supplies a tested implementation.
- No request in this handoff has been run against the live project database as
  part of this documentation task. The listed statuses are expected contract
  outcomes, not claimed Postman results.
