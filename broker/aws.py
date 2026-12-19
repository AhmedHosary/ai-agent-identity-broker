"""Optional: turn a task-scoped grant into AWS credentials.

The broker assumes a role with STS and passes a session policy built from the
granted scopes, so the effective permissions are the intersection of the role
and this one task. SourceIdentity records which agent acted, and it cannot be
changed for the rest of the session chain.
"""
from __future__ import annotations

SCOPE_ACTIONS = {
    "tickets.read": (["dynamodb:GetItem", "dynamodb:Query"], "arn:aws:dynamodb:*:*:table/tickets"),
    "repo.delete": (["codecommit:DeleteRepository"], "arn:aws:codecommit:*:*:*"),
    "db.rotate_password": (["secretsmanager:RotateSecret"], "arn:aws:secretsmanager:*:*:secret:db/*"),
}


def session_policy(scopes: list[str]) -> dict:
    statements = []
    for s in sorted(scopes):
        if s in SCOPE_ACTIONS:
            actions, resource = SCOPE_ACTIONS[s]
            statements.append({"Sid": s.replace(".", "").replace("_", ""), "Effect": "Allow",
                               "Action": actions, "Resource": resource})
    if not statements:
        raise ValueError("no AWS permissions for these scopes")
    return {"Version": "2012-10-17", "Statement": statements}


def assume_for_task(role_arn: str, agent: str, user: str, scopes: list[str], task_id: str):
    import json

    import boto3  # optional dependency

    sts = boto3.client("sts")
    return sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=f"{agent}-{task_id}"[:64],
        DurationSeconds=900,                          # STS minimum
        Policy=json.dumps(session_policy(scopes)),
        SourceIdentity=agent,
        Tags=[{"Key": "on-behalf-of", "Value": user}, {"Key": "agent", "Value": agent}],
    )["Credentials"]
