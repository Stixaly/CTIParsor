- **An administrator can lift a sign-in lock without changing the password
  (#1216).** The Access page has an "Unlock sign-in" button for local users, and
  the API has `POST /api/admin/users/{user_id}/unlock`. The password, the
  sessions and the tokens stay as they are. The action goes to the audit trail.
