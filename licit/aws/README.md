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
| Its own VPC (`10.42.0.0/16`), an internet gateway, one route table and two public subnets in two availability zones | Licit's own small network, so it never depends on your default VPC and the create page asks no network questions. The server sits in the first subnet. It has a public address only so it can download its release and updates; nothing can connect in to it from the internet. The private link needs two zones. |
| API Gateway HTTP API (one `$default` route, one integration) | The HTTPS address for the console. It adds a secret header (`x-licit-edge`) to every request; the console refuses requests without it. It forwards every path, query, method, header and body unchanged. |
| API Gateway VPC link, a Cloud Map HTTP namespace, a Cloud Map service and one registered instance (the server's private address, port 8080) | The private link. API Gateway looks the server up in Cloud Map and sends each request through the VPC link to the server's **private** address. |
| Two security groups | The server's group lets in TCP 8080 **only from the link's group**; no other inbound rule, no CIDR, no SSH. It can send anything out (downloads). The link's group has no inbound rule and may send only TCP 8080 to the server's group. |
| IAM role | Only `AmazonSSMManagedInstanceCore`, so you can reach the server through Systems Manager (Session Manager) for repair. Nothing else. |

Everything taggable is tagged `Project=licit`. There is no bucket in your account: the code
comes from a public GitHub release.

**The path of a request.** Your browser talks HTTPS to AWS's address
(`https://<id>.execute-api.<region>.amazonaws.com`). API Gateway then sends the request over
the VPC link into your private network and on to the server's private address on port 8080.
That last hop is plain HTTP, but it never leaves your own private network, and only the link
may open it. The server's port 8080 is not reachable from the internet.

## How the install runs
1. CloudFormation makes the pieces (an estimate: about 5 to 10 minutes; the VPC link is
   usually the slowest piece).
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
About **US$20 a month**, unchanged from before. This is an estimate, not a quote, and the
prices below are as far as we know them (16 Dec 2026; check AWS's pricing pages for your region):
- server (`t4g.small`) about $15.50;
- the server's public IPv4 address (used only for downloads) about $3.65, the same as the Elastic IP it replaces;
- disk about $1.60;
- Cloud Map: about $0.10 a month for the one registered instance, plus about $1 per million
  lookups; an HTTP namespace makes no Route 53 hosted zone, so no zone charge;
- the VPC link for an HTTP API: no charge of its own as far as we know (the REST API kind needs a
  load balancer; this one does not);
- the VPC, subnets, internet gateway and route table: no charge;
- the HTTPS address: pennies at light use.

## How to remove it
From the setup app, or with `deploy.destroy(profile, region)`, or by hand: delete the
`licit` stack in the CloudFormation console. That removes the server, its disk, the private
network, the private link and the HTTPS address. Your keys in the safes are deleted with the
server's disk. Removing the VPC link can take several minutes while AWS releases its network
interfaces.

## Honest limits
- A pasted key travels browser → HTTPS → console → intake → safe. It passes through the console's memory. It is never stored outside the safe, never logged, never sent to the front.
- Sign-in is email and password, not passkeys.
- Read-only tools only. No writes.
- One server, one region. The same box runs every process, as separate OS users.
- No port on the server is open to the internet. Traffic between the HTTPS address and the server is plain HTTP inside your own private network (VPC); only the VPC link's security group may open port 8080. Anyone who can change your VPC, security groups or API Gateway in your AWS account could change that.
- The edge secret is not hidden from people in your own AWS account: anyone who can read the stack's id or the server's user data can work it out.
- The server needs the internet to install: GitHub for the code, the Amazon Linux mirrors for Python and PyPI for `cryptography`.
- No backups yet. Removing the stack removes everything.
