# Identity broker for AI agents

AI agents usually run with a long-lived API key that can do everything the
agent might ever need, for every user, forever. One prompt injection and that
key works for the attacker.

This broker gives every agent task its own credential instead: short-lived,
limited to what both the agent and the user are allowed, bound to the agent's
key, and logged with both names. High-risk actions wait for the user's approval
and work exactly once.

```mermaid
sequenceDiagram
  participant U as User (alice)
  participant A as Agent (support-assistant)
  participant B as Broker
  participant T as Tool server
  U->>A: "answer ticket 4711"
  A->>B: token exchange (RFC 8693)<br/>subject = alice's token, actor = agent's signed assertion<br/>scope = tickets.read email.send, DPoP proof
  B->>B: agent allowed ∩ alice allowed ∩ requested
  B-->>A: 5-minute token: sub=alice, act=support-assistant,<br/>scope, task, cnf.jkt (bound to agent key)
  A->>T: call tickets.read with token + DPoP proof
  T->>T: verify signature, audience, expiry, scope, key binding
  T-->>A: result
```

## What each control stops

| # | Attack | Result | Control |
|---|---|---|---|
| 1 | Normal task | token for exactly `tickets.read email.send`, 5 minutes | scope intersection, short TTL |
| 2 | Prompt-injected agent calls `repo.delete` with its task token | 403 | scope per task |
| 3 | Agent asks for a scope outside its role | 403 | agent policy |
| 4 | Agent acts for a user who lacks the permission | 403 | user policy (no confused deputy) |
| 5 | High-risk `db.rotate_password` | waits for the user, then a 60-second single-use token; second use refused | approval + introspection |
| 6 | Token stolen from logs, used with another key | 401 | DPoP key binding (RFC 9449) |
| 7 | Captured request replayed | 401 | DPoP proof `jti` replay check |
| 8 | Rogue process claims an agent's name | 400 | agent assertion signed by its registered key |
| 9 | Agent misbehaves | all new tokens refused, high-risk tokens dead at once | kill switch |

`python demo.py` runs all of them; CI runs it on every push:

```
PASS  1. support agent gets a task token for alice (tickets.read, email.send)  HTTP 200
PASS  2. injected agent tries repo.delete with the same token                  HTTP 403  scope repo.delete not granted for this task
PASS  6. attacker steals alice's token, uses it with their own key             HTTP 401  token is bound to another key (stolen token?)
...
15/15 as expected; 9 audit events
```

## Standards it builds on

* OAuth 2.0 Token Exchange, RFC 8693: `subject_token` (the user) and `actor_token` (the agent), `act` claim in the result
* DPoP, RFC 9449: sender-constrained tokens, `cnf.jkt`, `ath`
* JWT client assertion (RFC 7523 style) for agent authentication
* Token introspection, RFC 7662, for revocation and single use
* Zero Trust (NIST SP 800-207): per-request decisions, least privilege, no standing access

## AWS

`broker/aws.py` turns a grant into AWS credentials: STS `AssumeRole` with a
session policy built from the scopes (so the effective permissions are the
role's AND the task's), `SourceIdentity` set to the agent, and session tags
for the user. CloudTrail then shows which agent did what for whom.

## Policy

`config/policy.yaml` lists tools with a risk level, agents with their allowed
scopes and owners, and users with their permissions. In production the user
side comes from the identity provider and the policy from a policy engine
such as OPA; the [Zero Trust gateway](https://github.com/AhmedHosary/zero-trust-ai-gateway)
shows that pattern.

## Run

```bash
pip install -r requirements.txt
python demo.py
pytest -q
```

## Scope and limits

Demo identity provider and in-memory state. A production broker would keep
keys in an HSM or KMS, approvals and revocations in a database, push approval
requests to the user's phone, and register agents through workload identity
(e.g. SPIFFE or cloud instance identity) instead of an admin call.

## License

MIT
