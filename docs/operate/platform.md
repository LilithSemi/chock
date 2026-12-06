# Chock platform

```
chock login --platform https://chock.example.com
chock login --platform https://chock.example.com --enroll --machine-name build-box
SSL_CERT_FILE=/etc/ssl/private-ca.pem chock login --platform https://chock.example.com
```

A Chock platform holds the configuration and the policy of an organization.
A login on this machine gets a credential that covers one organization, and
nothing else on the platform.

The url must be `https`, and it must carry no path, no user name, no query and
no fragment. A `file://` path is refused, because a platform answers requests
and a file does not. Chock follows no redirect to any of the platform's
endpoints, so the api must answer on the url you give. Every endpoint sits at a
fixed path under `/api/v1`, and Chock reads no discovery document.

Give the platform its own name, the one it publishes. Chock lower cases the
host and drops a `:443`, because those name the same place, and it keeps any
other port. A path is refused rather than rewritten. The reason is the org
policy: the platform puts its own name inside what it signs, and Chock compares
the two byte for byte.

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

## The organization's policy

An organization can give its machines a policy bundle, which is a ceiling: a
project's own `chock.zon` may narrow it and may not widen it. The platform
signs the bundle, and Chock installs it only when the signature holds.

`chock login --platform` reads the keys the platform signs with and keeps them
beside the login. The list is public and carries no token.

Each `chock run` with a platform login asks the platform for the bundle of that
organization, and then checks four things before it writes anything:

- the signature, against a key the platform published
- the issuer, which must be the organization this machine logged in to
- the date, which must not be older than the installed copy's
- the text, which must parse as a bundle this build reads

A bundle that passes is written to `org-policy.zon` in the Chock data
directory, with the signature beside it in `org-policy.zon.sig`. An
organization with no policy yet answers that it has none, and nothing on the
machine changes.

A bundle names the key that signed it. When that key is one this machine has
never seen, Chock reads the published list again, once, and stores it. A key
nobody publishes is refused.

When any check fails, or the platform cannot be reached, Chock says so and the
copy already installed keeps binding the session, whatever its date says.
Dropping a bundle is the one change that could only widen what a session may
do. With nothing installed, the session says so and runs under no org policy.

A subagent reads the installed copy, the same file its parent read, and fetches
nothing of its own. `--org-bundle <path>` names a file for one session and
fetches nothing either.

A machine logged in to two organizations fetches no bundle at all, because one
installation holds one policy. Log out of the organizations the machine does
not take its policy from.

## Signed commits

A session whose organization's policy is bound signs every commit it makes.
Chock writes the commit object itself, so it signs the bytes where it builds
them: no `ssh-keygen` runs, no agent socket exists, and the private key is
never written anywhere.

`chock login --platform` makes an Ed25519 key, keeps it with the login in the
credentials store, and registers the public half with the platform. The
platform answers with the name and address this login signs as. A platform that
will not take the key does not fail the login: everything else works and
commits are left unsigned.

Each `chock run` asks the platform who this login signs as, because the address
changes once a person connects GitHub on the dashboard. Chock never builds that
name or address itself. A signed commit carries them as its author and its
committer, which is the only identity its signature verifies against.

Chock leaves commits unsigned, says so once and runs on, when any of these is
true:

- the organization gave no policy, or the installed policy is not bound
- this machine holds no key for the login
- the platform has no key registered for the login
- the platform cannot be reached or will not answer

A login that already registered a different key is refused with a 409, and
chock stores nothing. The private half of that other key is on another machine,
so a key stored here would sign commits nobody could verify. Log in again on
this machine to get a key it can use.

### Verifying a signature

Signatures use the `git` namespace, so `git verify-commit` reads them with an
`allowed_signers` file:

```
git config gpg.format ssh
git config gpg.ssh.allowedSignersFile /path/to/allowed_signers
git verify-commit HEAD
```

`GET <platform>/api/v1/allowed-signers` with a login's token serves that file,
with each key's current commit address first.

A good signature from git is not the whole check. `git verify-commit` accepts
any key in the file, and never compares the signer with the committer, so one
member of an organization can sign a commit that names another as its
committer. A verifier must also check that the signer, which
`git log --format=%GS` prints, is the commit's committer address.

A subagent signs nothing of its own. It commits through its parent's session.

## A private certificate authority

Set `SSL_CERT_FILE` to a PEM file to verify the platform against your own
authority. See [credentials.md](credentials.md) for what that variable
replaces.
