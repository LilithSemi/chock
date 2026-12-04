# Chock platform

```
chock login --platform https://chock.example.com
chock login --platform https://chock.example.com --enroll --machine-name build-box
SSL_CERT_FILE=/etc/ssl/private-ca.pem chock login --platform https://chock.example.com
```

A Chock platform holds the configuration and the policy of an organization.
A login on this machine gets a credential that covers one organization, and
nothing else on the platform.

The url must be `https`, and it must carry no user name, no query and no
fragment. A `file://` path is refused, because a platform answers requests and
a file does not. Chock follows no redirect to any of the platform's endpoints,
so the api must answer on the url you give. Every endpoint sits at a fixed path
under `/api/v1`, and Chock reads no discovery document.

## A person approves the login

`chock login --platform <url>` starts a device login. Chock prints a url and a
short code, opens your browser at that url, and waits while you approve the
login there. A person approves one login for one organization.

The approval page shows a label for the machine that asked, which is `Chock on
<host name>`.

When the platform says the login is approved, Chock asks it who the credential
speaks for, and stores the credential under the organization it names.

## A machine enrolls for CI

`--enroll` takes an enroll token instead of a browser. The token is read the
way a password is read, so it never appears in an argument:

```
printf '%s' "$CHOCK_ENROLL_TOKEN" | chock login --platform https://chock.example.com --enroll --password-method stdin
```

`--machine-name` names the machine on the platform. Without it the host name is
the name. The name takes letters, digits, dot, underscore and dash, and at most
64 of them.

An enroll token is spent by the first machine that uses it. A second use is
refused.

A credential a CI job gets this way may carry no refresh token. Chock says so
at the end of the login, with the number of minutes it has left, because a
credential with no refresh token cannot be renewed and the job has to finish
inside that time.

## One login for each organization

A machine keeps one login for each organization on a platform. A second login
for the same organization as a different person, or as a machine where a person
is already logged in, would drop the first one, so Chock refuses it and names
the login that is already there. `--replace` says it was meant.

Two organizations on one platform are two logins, and neither touches the
other.

## Renewal

The access token lasts about an hour, and Chock renews it from the refresh
token before it ends. A renewal takes a lock for that one login, reads the
stored credential again inside the lock, and sends nothing when another process
has already renewed it. The new pair is written to the store before anything
spends the new access token.

The platform drops a login when it is shown a refresh token after a newer one
has been used, so two renewals at once, or a retry of a token that has already
been replaced, would end the login.

## Ending a login

```
chock logout --platform https://chock.example.com
chock logout --platform https://chock.example.com --org 0b7c1f2e-3a4d-4b5c-8d9e-0f1a2b3c4d5e
```

`chock logout` revokes the credential on the platform and then drops it from
the store. Both halves matter. A credential that is only deleted here stays
valid on the platform, for 30 days for a person and with no end for a machine.

The request carries the access token as a Bearer and the refresh token in the
body together, so the age of the access token does not matter. An ephemeral CI
credential has no refresh token and sends the Bearer by itself.

When the platform says it does not know the credential, the login has already
ended there and only the stored value is left to drop.

When the platform refuses for any other reason, the credential stays in the
store and the command says so, because a credential deleted here and still
live there is one nobody can end. Run the command again.

`--org` says which organization to leave, and is needed only when this machine
holds a login for more than one organization on that platform. Without it the
command names the ones it found.

Revoking a machine credential also ends the CI enroll tokens that machine
minted and the ephemeral credentials taken from them. Those normally live in
the CI jobs rather than on the machine, so Chock drops only the credential it
revoked. An ephemeral credential still in the store is left alone, and the
first use that the platform refuses is what drops it.

A credentials store that cannot delete, such as SecretSpec, keeps the revoked
value. Chock names it and says to remove it where the store declares it.

## A private certificate authority

Set `SSL_CERT_FILE` to a PEM file to verify the platform against your own
authority. See [credentials.md](credentials.md) for what that variable
replaces.
