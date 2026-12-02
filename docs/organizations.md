# Organizations

Organization owners and administrators manage the organization contact email
and its email-notification preferences from the organization email settings
page at `/orgs/{slug}/email`. Email changes do not replace the current address
until the verification link is used. Removing the organization address sends
future notices to the owner's account email.

## Notification preferences

The preference form is available to organization owners and administrators.
It posts to `/orgs/{slug}/email/preferences` with a CSRF token. The seven
boolean preferences are:

- `use_owner_email`
- `notify_new_member`
- `notify_member_leave`
- `notify_role_change`
- `notify_token_activity`
- `notify_activity_summary`
- `notify_billing`

An unchecked checkbox is omitted from the form and means `false`. Security
alerts are always enabled; they are not stored as an organization preference
and cannot be changed through the form or API. Saving preferences creates the
`org.email_preferences_changed` audit event.

The API endpoints are:

| Method | Endpoint | Behavior |
|---|---|---|
| `GET` | `/api/v1/orgs/{slug}/email/preferences` | Returns the seven saved booleans. |
| `PUT` | `/api/v1/orgs/{slug}/email/preferences` | Replaces all seven booleans. Every field is required; unknown fields and non-boolean values return `400`. |

Both API operations require an authenticated organization owner or
administrator. Configure a working outbound SMTP relay for email delivery. If
SMTP is unavailable, the application keeps notifications in the organization
dashboard without sending email. See the [API reference](api.md) for the
related email-verification endpoints.
