# PI4Hockey Changelog

## 2026-12-14 - Manual Released Roster Management

### Added
- Manual White/Dark player swaps after roster release.
- Direct waitlist additions to a selected team.
- Waitlist replacement preserving exact team assignment.
- Confirmation before manual team swaps.

### Preserved
- Automatic skill-based assignment for late public registrations.
- Administrative capacity overrides.
- Protected mutations and recovery snapshots.
- Existing authentication and database configuration.
- Render and Neon PostgreSQL compatibility.
- Existing seven environment variables.

### Protection
- Automatic full-roster rebalancing remains disabled.
- Unselected player team assignments remain unchanged.
- Outgoing replacement players are removed, not waitlisted.

### Deployment
No database schema migration or additional environment
variables are required by this roster-management update.
