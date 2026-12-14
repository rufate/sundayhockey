# PI4Hockey

Phan's Hockey Portal

## Hosting

- GitHub: shared application source
- Render: Docker web services
- Neon.tech: PostgreSQL databases

## Portals

- https://hockeytest.onrender.com
- https://fridayhockey.onrender.com
- https://sundayhockey.onrender.com

Each portal uses its existing independent Neon database.

## Render Environment Variables

Retain the seven existing environment variables:

ADMIN_PASSWORD
ADMIN_TOKEN_SECRET
AUTO_RECONCILE_LOCAL_TO_DB
COLLECTOR_PASSWORD
DATABASE_URL
GOALIE_PASSWORD
REQUEST_SELF_HEAL_ENABLED

No additional manually configured variables are required.

ADMIN_TOKEN_SECRET must contain at least 32 characters.

AUTO_RECONCILE_LOCAL_TO_DB is retained for compatibility.
The current application does not actively use this variable.

REQUEST_SELF_HEAL_ENABLED retains its existing behavior.

Never publish actual passwords, secrets or database URLs.

## Neon PostgreSQL

Retain each portal's existing DATABASE_URL.

Use sslmode=verify-full for TLS certificate verification.

Back up existing databases before deployment.

Do not connect multiple portals to the same database.

Application startup may initialize or migrate database
tables and settings.

## Render Deployment

Runtime: Docker
Dockerfile: ./Dockerfile
Root directory: repository root
Health check path: /health

Render automatically supplies the application port
and external service URL.

## Portal Settings

Game schedules, registration codes, payment email,
regular players, capacity and other portal settings
are managed through Admin and PostgreSQL.

Existing database settings should be retained.

New databases require initial portal configuration
through Admin before accepting registrations.

## Authentication

MFA, trusted MFA devices and persistent IP lockouts
are removed from this export.

Administrator, goalie and collector password
authentication remains enabled.

Passwords are configured through Render.

JWT authentication, CSRF protection, role isolation
and basic login throttling remain enabled.

## Runtime Storage

The application runs as non-root UID 20001.

Runtime files are stored under /app/state.

Without a persistent disk, local session state
and local backup files may be lost on redeployment.

Neon remains the primary database.

## Deployment Order

1. Test
2. Friday
3. Sunday

Verify the Test portal before deploying production.

Check authentication, existing database settings,
registration, cancellation, waitlist promotion,
capacity enforcement, roster release, payment
announcements and scheduled operations.

## Raspberry Pi Production Server

This export is independent of the local PI4Hockey
production applications and databases.


## December 14, 2026 Update

Manual released-roster management is now available.

Administrators can swap selected players between teams,
add waitlisted players directly to White or Dark, and
replace roster players without automatically rebalancing
the remaining roster.

The existing Render and Neon deployment configuration
and seven environment variables remain unchanged.

See CHANGELOG.md for release details.
