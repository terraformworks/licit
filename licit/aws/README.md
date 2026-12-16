# Licit on your own AWS account

Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026. Contract in `../V0.md`.

One CloudFormation template (`template.json`) installs Licit in your account and region.
There are two ways to start it, and both use the same template:

- **From the website, no command line.** The setup page makes your owner link, keeps the
  link in your browser, and opens AWS's own "quick create stack" page with only the link's
  fingerprint (`OwnerTokenHash`) filled in. You press Create in AWS.
- **From your computer.** The local setup app calls `deploy.create(...)`, which runs
  `aws cloudformation create-stack --template-url …` with the same fingerprint.

Nothing is created until you press Create.

## What the stack creates, and why
| Piece | Why |
|---|---|
| One EC2 server (`t4g.small`, arm64, Amazon Linux 2023) | Runs Licit: console, front, broker, relay. Each runs as its own OS user. |
| 20 GB encrypted gp3 disk | Holds the code, the safes and the activity log. |
| Elastic IP | A fixed address, so the HTTPS address always finds the server. |
| API Gateway HTTP API | The HTTPS address for the console. It adds a secret header (`x-licit-edge`) to every request; the console refuses requests without it. |
| Security group | Lets in TCP 8080 only. No SSH. |
| IAM role | Only `AmazonSSMManagedInstanceCore`, so you can reach the server through Systems Manager (Session Manager) for repair. Nothing else. |

Everything is tagged `Project=licit`. The server uses the default VPC; there is no subnet setting.
There is no bucket in your account: the code comes from a public GitHub release.

## How the install runs
1. CloudFormation makes the pieces (about 3 to 5 minutes).
2. The server's start-up script (user data in `template.json`) writes
   `/etc/licit/bootstrap.env` (mode 0600): the HTTPS address, the edge secret, the owner
   link's fingerprint and the release address and SHA-256.
3. It downloads the release from `ReleaseUrl`, checks its SHA-256 against `ReleaseSha256`
   and stops if they differ. Then it unpacks it to `/opt/licit/app.new` and runs
   `licit/aws/bootstrap.sh` from there. Log: `/var/log/licit-userdata.log`.
4. `bootstrap.sh` installs Python, makes the four users, moves the code to
   `/opt/licit/app`, writes `/etc/licit/config.json` itself, runs `licit.serve init` and
   starts four systemd services. Log: `/var/log/licit-bootstrap.log`. When it is done it
   writes `/var/lib/licit/READY`.
5. The setup page (or `create`) waits for `/healthz` on the HTTPS address, then opens the
   console with the one-time owner link. Only the link's fingerprint is on the server.

**The edge secret** is the id at the end of the stack's own id (`AWS::StackId`). The
template uses it both for the header and on the server, so no one has to type or carry it.

To re-run the install steps on a running server, open a Session Manager shell and run
`sudo bash /opt/licit/app/licit/aws/bootstrap.sh`.

## Making a release
`python -m licit.aws.release --version v0.1.0 --out DIR` writes `DIR/licit.tar.gz` and
`DIR/licit-template.json` (the template with `ReleaseUrl` and `ReleaseSha256` filled in for
that version) and prints the SHA-256. The bundle is byte-for-byte reproducible. It makes no
network calls: attach `licit.tar.gz` to the GitHub release `v0.1.0`, and put
`licit-template.json` at the public address the setup page links to.

## Cost
About **US$20 a month**. This is an estimate, not a quote: server about $15.50, Elastic IP
about $3.65, disk about $1.60, the HTTPS address pennies at light use.

## How to remove it
From the setup app, or with `deploy.destroy(profile, region)`, or by hand: delete the
`licit` stack in the CloudFormation console. Your keys in the safes are deleted with the
server's disk.

## Honest limits
- A pasted key travels browser → HTTPS → console → intake → safe. It passes through the console's memory. It is never stored outside the safe, never logged, never sent to the front.
- Sign-in is email and password, not passkeys.
- Read-only tools only. No writes.
- One server, one region. The same box runs every process, as separate OS users.
- The server's port 8080 is open to the internet. The console answers only requests carrying the edge secret, but traffic between the HTTPS address and the server is plain HTTP.
- The edge secret is not hidden from people in your own AWS account: anyone who can read the stack's id or the server's user data can work it out.
- The server needs the internet to install: GitHub for the code, the Amazon Linux mirrors for Python and PyPI for `cryptography`.
- No backups yet. Removing the stack removes everything.
