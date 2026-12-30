# LAKSHYA CONTROL CENTER

Separate Flask backend + web dashboard for LAKSHYA DEBLOATER. The Android APK remains a normal-user app; no admin panel or owner password is placed inside the APK.

## Deploy on Render (easy path)

1. Create a new GitHub repository named `LAKSHYA-CONTROL-CENTER` and upload the contents of this folder.
2. In Render choose **New + → Blueprint**, connect that repository, and deploy `render.yaml`.
3. When Render asks for environment values, set:
   - `OWNER_USERNAME`: your owner login name.
   - `OWNER_PASSWORD`: a unique password with at least 14 characters.
   - `SECRET_KEY`: Render can generate this automatically; keep it private.
4. The Blueprint creates a PostgreSQL database and web service. Wait for deploy to finish.
5. Open the service URL. Sign in with the owner credentials.

## Dashboard features in this starter

- Owner-only global maintenance toggle and custom maintenance message.
- Minimum supported version setting.
- Owner can create/disable admin accounts.
- Registered device list and owner-only block/unblock.
- Recent audit events.
- Password hashing, secure session cookies, CSRF form tokens, login rate limiting.

## API

- `POST /api/v1/register` JSON: `{"install_id":"random-install-id","app_version":"1.0.0"}`.
- `GET /api/v1/status?install_id=...` with `X-Device-Token: ...`.
- `GET /health`.

The APK integration is a separate next step. Until the Android app calls these endpoints, the dashboard will not list APK users and remote maintenance/blocking will not affect installed APKs.

## Important deployment/security notes

- Do not commit `.env`, passwords, database URLs, or secret keys.
- Use a unique owner password and enable MFA on your hosting/GitHub accounts.
- The API registration endpoint is a starter flow, not proof of a real person's identity. The APK must generate a random per-install ID and store its returned device token securely. Anyone can potentially create a fake install ID; add stronger abuse controls before a public launch.
- Remote controls apply when the app next reaches the server. Offline devices cannot receive immediate changes.
- Back up the PostgreSQL database before production use.
- This starter has not been security-audited or load-tested. Test with a small group before wider distribution.
