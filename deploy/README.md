# Deploying the demo

The demo runs as three containers: the scenario server `SS_j` (with the console)
and one device agent `SD_i` per user. They are separate services on purpose — the
scheme's claim is that `SS_j` never learns `ID_i`, `PW_i`, `BIO_i`, `r_i` or
`sk_i`, and keeping the devices out of the server's process and data directory is
what makes that visible rather than merely asserted.

## Why ECS Express Mode

A browser only opens a camera in a **secure context**: HTTPS, or localhost. Over
plain HTTP on a LAN address (`http://10.x.x.x:5101`) it refuses. So the facial
sign-in work needs HTTPS, which needs a certificate, which normally needs a
domain.

ECS Express Mode gives each service an address of its own at
`https://<name>.ecs.<region>.on.aws`, with the load balancer, certificate and DNS
created for you. No domain to buy, nothing to renew. It also shares one load
balancer across services, so three services cost one balancer, not three.

AWS App Runner would have done the same job and is simpler, but it stopped
accepting new customers on 30 April 2026; Express Mode is the replacement AWS
points to.

## Try it locally first

Nothing here has been built or run — this project has no Docker daemon available
to test against — so validate the image locally before paying for anything:

```bash
docker compose up --build
```

Console at <http://localhost:5000>, Alice at <http://localhost:5101>, Bob at
<http://localhost:5102>. Walk the demo once. If it works there it will work on
Fargate; if it does not, fix it locally where the loop is seconds, not minutes.

## Real faces

The device agents run with simulated faces by default. To use the webcam, set
`BIO_MODE=camera` on the alice and bob services (or `--bio camera` locally). The
two OpenCV face models are baked into the image at build time rather than
downloaded on first use, so a task with no outbound internet still works and a
cold start does not stall on a download.

This is the reason the deployment needs HTTPS: browsers only open a camera in a
secure context, so `BIO_MODE=camera` cannot work over plain HTTP on a LAN address.

## Deploy from GitHub (no Docker on your laptop)

The repository builds and deploys itself. Actions tab -> **Deploy to AWS** ->
*Run workflow*. Nothing is installed locally and nothing is built on your
machine.

- **First time:** tick **create**. It builds, pushes, and creates the three
  services, then prints their URLs and ARNs.
- **After that:** leave it unticked. It builds, pushes, and rolls the existing
  services onto the new image.

Images are tagged with the commit as well as `latest`, so an update is a real
change rather than a hope that the task pulls again, and a rollback is one tag
away.

### One-time AWS setup

GitHub authenticates with OIDC: it proves who it is and assumes a role in your
account for the few minutes a run takes. No AWS keys are stored in the
repository, which matters more than usual in a project about not leaking
secrets.

1. **IAM -> Identity providers -> Add provider -> OpenID Connect**
   - Provider URL `https://token.actions.githubusercontent.com`
   - Audience `sts.amazonaws.com`

2. **IAM -> Roles -> Create role -> Web identity**, pick that provider and
   audience, and restrict it to this repository — edit the trust policy so the
   condition reads:

   ```json
   "StringLike": {
     "token.actions.githubusercontent.com:sub": "repo:MappleLeafed/IT-429:*"
   }
   ```

   Without that condition any repository on GitHub could assume the role.

3. Attach permissions for ECR and ECS. `AmazonEC2ContainerRegistryPowerUser`
   plus `AmazonECS_FullAccess` is the quick way; narrower is better if you have
   the patience.

4. Repository **Settings -> Secrets and variables -> Actions**:
   - secret `AWS_ROLE_ARN` — the role's ARN
   - after the first `create` run, variables `SERVER_SERVICE_ARN`,
     `ALICE_SERVICE_ARN`, `BOB_SERVICE_ARN` from the run's log

## Deploy from a laptop instead

Only if you would rather not use Actions; it needs Docker locally.

## Deploy

```bash
./deploy/build-and-push.sh ap-south-1          # build, create the ECR repo, push
./deploy/deploy-aws.sh     ap-south-1          # create the three services
```

`ap-south-1` (Mumbai) is the closest region; any region works.

The order matters: the server is created first because the devices need its URL.
The devices are **not** told their own URL. Behind a load balancer a container
cannot know its public name, so `TRUST_PROXY_HOST=1` lets each device read it off
the proxy's headers on the first request and announce that to the server. Those
headers are caller-supplied, which is why this is opt-in and off by default.

### Prerequisites

The two IAM roles Express Mode needs, if your account does not have them yet:

- `ecsTaskExecutionRole` with the `AmazonECSTaskExecutionRolePolicy` managed policy
- `ecsInfrastructureRoleForExpressServices`, created for you the first time you use
  Express Mode from the console — doing one console deployment first is the easy
  way to get it

## Pin every service to one task

**Do this before demonstrating.** The scenario server keeps the scene and the
public-channel mailboxes in memory:

```python
scene = {}       # avt -> avatar config currently rendered
mailboxes = {}   # avt -> pending messages
```

With two tasks behind the load balancer, Alice renders into one task's scene and
Bob looks at the other and sees nothing — avatar authentication then fails in a
way that looks random. In the ECS console, for each service: **Auto scaling →
minimum 1, maximum 1**.

If this ever needed to scale for real, that state belongs in ElastiCache and the
JSON databases in DynamoDB. For a demo, one task is the right answer.

## What this deployment is not

Each device agent simulates **one** phone. `PROFILE` and the in-memory session are
module-level globals and there are no cookies, so every visitor to Alice's URL
shares the same Alice: the first to register owns the profile, and the next
person's browser shows that session. That is fine for a demo you drive, and wrong
for an unattended public link. Making it per-visitor means keying the device state
on a browser cookie — a contained change, but a real one.

Keep that in mind before adding facial sign-in on a public URL: the embedding must
be computed **in the browser** and reach only the device agent. The raw image must
never be uploaded or stored, by the scenario server or in S3. That is not caution
bolted on, it is the property the project exists to demonstrate.

## Costs and teardown

Billing runs while the services exist — one shared load balancer plus three
Fargate tasks. Delete them when the demo is over:

```bash
aws ecs describe-express-gateway-service --region ap-south-1 --service-arn <arn>
aws ecs delete-express-gateway-service   --region ap-south-1 --service-arn <arn>
```

State lives in the container, so a redeploy starts clean — which is what
`run_demo.py --fresh` does locally anyway.
