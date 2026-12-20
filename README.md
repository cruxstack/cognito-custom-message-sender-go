# cognito-custom-message-sender-go

An AWS Lambda function for the Amazon Cognito
[custom email](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-email-sender.html)
and [custom SMS](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-sms-sender.html)
sender triggers, where a
[Rego](https://www.openpolicyagent.org/docs/policy-language) policy you write
decides whether and how each message is sent.

## Features

- Pick templates and senders per app client, so one pool serves many apps
- Deny messages you don't want to send
- Send email through Amazon SES or SendGrid, with failover between them
- Send SMS through Amazon SNS, compatible with the earlier Node.js sender
- Verify email addresses before sending, offline or with SendGrid
- Rate limit by address, user and message class against SMS pumping
- Decrypts codes only for messages it sends, and masks personal data in logs

## How it works

1. Cognito invokes the function with the event and a code encrypted with
   your KMS key.
2. Optional rate limiting (and, for email, address verification) runs first.
3. Your policy evaluates the event and returns `allow` (with the template to
   use) or `deny`.
4. If allowed, the code is decrypted and sent with your template.

```rego
package cognito_custom_sender_email_policy

import rego.v1

result := {
    "action": "allow",
    "allow": {
        "srcAddress": "ACME <no-reply@example.com>",
        "providers": {"ses": {"templateId": "acme-code", "templateData": {"appName": "ACME"}}},
    },
}
```

The code is added to the template data as `code`. See
[policies](docs/policies.md) for the full input and result, and
[`examples/policies`](examples/policies) for tested examples.

## Usage

### With Terraform

The
[terraform-aws-cognito-custom-message-sender](https://github.com/cruxstack/terraform-aws-cognito-custom-message-sender)
module builds and deploys the function, with its KMS key. It needs Docker on
the machine that runs Terraform.

```hcl
module "cognito_message_sender" {
  source = "github.com/cruxstack/terraform-aws-cognito-custom-message-sender?ref=v4.x.x"

  email_sender_enabled        = true
  email_sender_policy_content = file("${path.module}/email-policy.rego")

  sms_sender_enabled        = true
  sms_sender_policy_content = file("${path.module}/sms-policy.rego")
}
```

### By hand

1. Download `bootstrap_linux_arm64.zip` (or `amd64`) from the
   [latest release](https://github.com/cruxstack/cognito-custom-message-sender-go/releases/latest).
2. Add your policy to the zip: `zip bootstrap_linux_arm64.zip policy.rego`.
   Or build and zip from source in one step with
   `make package POLICY=policy.rego`, which writes `dist/lambda.zip`.
3. Create a Lambda function with the `provided.al2023` runtime, the matching
   architecture, and handler `bootstrap`. Give its role the
   [IAM permissions](docs/configuration.md#iam-permissions) for the features
   you use.
4. Set the environment variables; at minimum:

   ```sh
   APP_KMS_KEY_ID=arn:aws:kms:us-east-1:111122223333:key/...
   APP_EMAIL_SENDER_POLICY_PATH=policy.rego
   ```

5. Allow `cognito-idp.amazonaws.com` to invoke the function, and set it as
   the user pool's `CustomEmailSender` (and `CustomSMSSender`) trigger along
   with the pool's `KMSKeyID`.

## Configuration

Environment variables, checked at startup. Booleans are `true` or `false`,
durations are Go durations such as `15m`, and lists are comma-separated. See
[configuration](docs/configuration.md) for failover, IAM and Lambda settings.

| Variable                                  | Description                                                               | Default                              |
| ----------------------------------------- | ------------------------------------------------------------------------- | ------------------------------------ |
| `APP_KMS_KEY_ID`                          | ARN of the KMS key the user pool encrypts codes with.                     | required                             |
| `APP_SEND_ENABLED`                        | `false` logs each message instead of sending it.                          | `true`                               |
| `APP_LOG_LEVEL`                           | `debug`, `info`, `warn` or `error`.                                       | `info`                               |
| `APP_EMAIL_SENDER_ENABLED`                | Handle `CustomEmailSender_*` events.                                      | `true`                               |
| `APP_EMAIL_SENDER_POLICY_PATH`            | Path to the email policy.                                                 | required when enabled                |
| `APP_EMAIL_PROVIDERS`                     | Providers in order, `ses` and `sendgrid`. More than one enables failover. | `ses`                                |
| `APP_EMAIL_HEALTH_CHECK_TTL`              | How long an SES account health check is cached.                           | `30s`                                |
| `APP_EMAIL_VERIFICATION_ENABLED`          | Verify the address before the policy runs.                                | `true`                               |
| `APP_EMAIL_VERIFICATION_PROVIDER`         | `offline` (syntax check) or `sendgrid`.                                   | `offline`                            |
| `APP_EMAIL_VERIFICATION_ALLOWLIST`        | Domains treated as valid without verification.                            | unset                                |
| `APP_EMAIL_RATE_LIMIT_ENABLED`            | Enable [rate limiting](docs/rate-limiting.md) for email.                  | `false`                              |
| `APP_EMAIL_RATE_LIMIT_TABLE_NAME`         | DynamoDB table for rate limit counters.                                   | required when enabled                |
| `APP_EMAIL_RATE_LIMIT_CONFIG`             | JSON that overrides the default email limits.                             | defaults                             |
| `APP_SMS_SENDER_ENABLED`                  | Handle `CustomSMSSender_*` events. See [SMS sender](docs/sms.md).         | `false`                              |
| `APP_SMS_SENDER_POLICY_PATH`              | Path to the SMS policy.                                                   | required when enabled                |
| `APP_SMS_RATE_LIMIT_ENABLED`              | Enable rate limiting for SMS.                                             | `false`                              |
| `APP_SMS_RATE_LIMIT_TABLE_NAME`           | DynamoDB table for rate limit counters; can be the email table.           | required when enabled                |
| `APP_SMS_RATE_LIMIT_CONFIG`               | JSON that overrides the default SMS limits.                               | defaults                             |
| `APP_SMS_HISTORY_TABLE_NAME`              | DynamoDB table for SMS history.                                           | unset (history off)                  |
| `APP_SMS_HISTORY_TTL`                     | How long history records are kept.                                        | `720h`                               |
| `APP_SMS_THROTTLE_PERIOD`                 | The window recent SMS attempts are counted over.                          | `15m`                                |
| `APP_SENDGRID_API_HOST`                   | SendGrid API host.                                                        | `https://api.sendgrid.com`           |
| `APP_SENDGRID_EMAIL_SEND_API_KEY`         | API key with Mail Send access.                                            | required for `sendgrid` sending      |
| `APP_SENDGRID_EMAIL_VERIFICATION_API_KEY` | API key with Email Address Validation access.                             | required for `sendgrid` verification |

## Documentation

| Document                                   | Covers                                                    |
| ------------------------------------------ | --------------------------------------------------------- |
| [Configuration](docs/configuration.md)     | Environment variables, failover, IAM and Lambda settings. |
| [Policies](docs/policies.md)               | Policy input and result, writing and testing policies.    |
| [Rate limiting](docs/rate-limiting.md)     | Email and SMS rate limits, the DynamoDB table, metrics.   |
| [SMS sender](docs/sms.md)                  | SMS history, phone numbers, migrating from Node.js.       |
| [Architecture](docs/architecture.md)       | Packages, the request flow and failure handling.          |
| [Upgrading to v3](docs/upgrading-to-v3.md) | Breaking changes from v2.                                 |

## Development

You need Go (the version in `go.mod`) and `make`. Every test runs offline,
and a [dev container](.devcontainer/devcontainer.json) is included.

```sh
make help           # list targets
make check          # lint, test and vulnerability check, as CI runs them
make test-e2e       # end-to-end tests through the real wiring
make test-policies  # example policies and their Rego unit tests
make build          # dist/bootstrap for arm64; GOARCH=amd64 for x86_64
```

`make test-dynamodb` runs the DynamoDB store tests against DynamoDB Local
(`docker run -p 8000:8000 amazon/dynamodb-local`).

Evaluate a policy against sample events, with no AWS access:

```sh
go run ./cmd/devtool eval \
  -email-policy examples/policies/email/route.rego \
  -events examples/events/email.json
```

Run the sample events through the whole sender with the settings in `.env`.
Nothing is sent unless you pass `-send` to `go run ./cmd/devtool run`, and
codes are treated as plaintext unless you pass `-aws`:

```sh
cp .env.example .env
make run
```

Pull request titles follow
[Conventional Commits](https://www.conventionalcommits.org/). Each merge to
`main` is tagged and released, with `bootstrap_linux_arm64.zip`,
`bootstrap_linux_amd64.zip` and `checksums.txt`. A breaking change to
configuration or the policy contract also needs a change to the Terraform
module and the upgrade guide.

## License

Apache-2.0. See [LICENSE](LICENSE).
