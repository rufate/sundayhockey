# PI4Hockey

Unified hockey registration and administration portal.

One application codebase supports three independent
deployments: Friday, Sunday and Test.

## Container build arguments

Dockerfile.nonroot supports APP_UID:

- Friday: 20002
- Sunday: 20003
- Test: 20001

## Configuration

Each portal requires independent environment settings,
PostgreSQL database, credentials and persistent storage.

Install dependencies using npm ci.

Configure PAYMENT_EMAIL privately before deployment.
Embedded email addresses have been sanitized for export.

## Development

Validate changes in Test before deploying to production.
Maintain source parity across all three portals.

## Security

Production secrets, database records, runtime data,
live Compose files and historical backups are excluded.

This is a source-code export, not a system backup.
Review source and assets before public publication.
