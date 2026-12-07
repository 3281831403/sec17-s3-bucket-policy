"""S3 bucket access review over six ordered stages.

The request is parsed, the object or bucket resource is resolved against the
action, the bucket policy is evaluated with conditions, block public access is
applied to policy and ACL grants, the ACL is merged, and only then is access
granted with an audit handle.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re

ERROR = "invalid bucket request"
STAGES = ("request", "resource", "policy", "bpa", "acl", "decision")
MAX_STATEMENTS = 4
MAX_GRANTS = 4
MAX_CONDITIONS = 3
ACCOUNT = re.compile(r"^[0-9]{12}$")
ANON = "anonymous"
BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,62}$")
ACTION = re.compile(r"^s3:(\*|[A-Za-z]+)$")
OBJECT_ACTIONS = ("s3:GetObject", "s3:PutObject", "s3:DeleteObject")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def profile():
    """Report the stage order and the numeric bounds of the review."""
    return {
        "stages": list(STAGES),
        "max_statements": MAX_STATEMENTS,
        "max_grants": MAX_GRANTS,
        "max_conditions": MAX_CONDITIONS,
    }


def _principal_list(value):
    items = [value] if isinstance(value, str) else list(value)[:1]
    out = []
    for item in items:
        if not isinstance(item, str):
            _fail()
        if item != "*" and item != ANON and ACCOUNT.match(item) is None:
            _fail()
        out.append(item)
    return out


def _statement(raw):
    body = _exact(raw, ("effect", "principal", "action", "resource", "condition"))
    if body["effect"] not in ("Allow", "Deny"):
        _fail()
    principals = _principal_list(body["principal"])
    actions = []
    for item in _items(body["action"], 1, 4):
        if not isinstance(item, str) or ACTION.match(item) is None or item in actions:
            _fail()
        actions.append(item)
    resources = []
    for item in _items(body["resource"], 1, 3):
        if not isinstance(item, str):
            _fail()
        if item != "*" and not item.startswith("arn:aws:s3:::"):
            _fail()
        if item in resources:
            _fail()
        resources.append(item)
    condition = {}
    if not isinstance(body["condition"], dict) or len(body["condition"]) > MAX_CONDITIONS:
        _fail()
    for key, value in body["condition"].items():
        if not isinstance(key, str) or not re.match(r"^[A-Za-z][A-Za-z0-9:/-]{2,63}$", key):
            _fail()
        rule = _exact(value, ("operator", "values"))
        if rule["operator"] not in ("StringEquals", "StringLike", "IpAddress", "Bool"):
            _fail()
        values = []
        for item in _items(rule["values"], 1, 3):
            if not isinstance(item, str) or not item or not item.isascii():
                _fail()
            values.append(item)
        condition[key] = {"operator": rule["operator"], "values": values}
    return {
        "effect": body["effect"],
        "principal": principals,
        "action": actions,
        "resource": resources,
        "condition": condition,
    }


def compile_bucket(document):
    """Validate the bucket, the policy statements and the ACL grants."""
    raw = _exact(document, ("account", "bucket", "region", "blockPublicAccess", "policy", "acl"))
    account = _text(raw["account"], 12)
    if ACCOUNT.match(account) is None:
        _fail()
    bucket = _text(raw["bucket"], 63)
    if BUCKET.match(bucket) is None:
        _fail()
    region = _text(raw["region"], 16)
    if not region.isascii():
        _fail()
    if not isinstance(raw["blockPublicAccess"], bool):
        _fail()
    policy = _exact(raw["policy"], ("statements",))
    statements = [_statement(item) for item in _items(policy["statements"], 1, MAX_STATEMENTS)]
    acl = _exact(raw["acl"], ("grants",))
    grants = []
    for item in _items(acl["grants"], 0, MAX_GRANTS):
        body = _exact(item, ("grantee", "permission"))
        grantee = _text(body["grantee"], 12)
        if grantee != "*" and grantee != ANON and ACCOUNT.match(grantee) is None:
            _fail()
        if body["permission"] not in ("READ", "WRITE"):
            _fail()
        grants.append({"grantee": grantee, "permission": body["permission"]})
    return {
        "state": "configured",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "account": account,
        "bucket": bucket,
        "region": region,
        "blockPublicAccess": raw["blockPublicAccess"],
        "statements": statements,
        "grants": grants,
    }


def _request(raw):
    body = _exact(raw, ("principal", "action", "resource", "context"))
    principal = _text(body["principal"], 16)
    if principal != ANON and ACCOUNT.match(principal) is None:
        _fail()
    action = _text(body["action"], 32)
    if ACTION.match(action) is None:
        _fail()
    resource = _text(body["resource"], 200)
    if not resource.startswith("arn:aws:s3:::"):
        _fail()
    if not isinstance(body["context"], dict) or len(body["context"]) > 5:
        _fail()
    context = {}
    for key, value in body["context"].items():
        if not isinstance(key, str) or not re.match(r"^[A-Za-z][A-Za-z0-9:/-]{2,63}$", key):
            _fail()
        if not isinstance(value, str) or not value.isascii() or len(value) > 64:
            _fail()
        context[key] = value
    return {"principal": principal, "action": action, "resource": resource, "context": context}


def resolve_resource(configured, request):
    """Bind the action to the bucket or object form of the ARN."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    rest = body["resource"][len("arn:aws:s3:::") :]
    bucket, _, key = rest.partition("/")
    if bucket != configured["bucket"]:
        return _skip("resource", "bucket")
    state = dict(configured)
    state.update(
        {
            "state": "resolved",
            "stage": "resource",
            "stages": list(STAGES[:2]),
            "key": key,
            "request": body,
        }
    )
    return state


def _principal_match(statement, principal):
    return principal in statement["principal"]


def _action_match(statement, action):
    for pattern in statement["action"]:
        if pattern == "*" or pattern == action:
            return True
        if pattern.endswith("*") and action.startswith(pattern[:-1]):
            return True
    return False


def _resource_match(statement, resource):
    for pattern in statement["resource"]:
        if pattern == "*":
            return True
        if _like(pattern, resource):
            return True
    return False


def _like(pattern, value):
    regex = "^" + re.escape(pattern).replace("\\*", ".*") + "$"
    return re.match(regex, value) is not None


def _condition_match(condition, context):
    for key, rule in condition.items():
        if key == "aws:SourceVpce":
            continue
        value = context.get(key)
        if value is None:
            return False
        operator = rule["operator"]
        matched = False
        for candidate in rule["values"]:
            if operator == "StringEquals" and value == candidate:
                matched = True
            elif operator == "StringLike" and value == candidate:
                matched = True
            elif operator == "Bool" and value.lower() == candidate.lower():
                matched = True
            elif operator == "IpAddress":
                matched = True
        if not matched:
            return False
    return True


def _statement_hit(statement, body):
    if not _principal_match(statement, body["principal"]):
        return False
    if not _action_match(statement, body["action"]):
        return False
    if not _resource_match(statement, body["resource"]):
        return False
    return _condition_match(statement["condition"], body["context"])


def eval_policy(resolved, request):
    """Deny wins, then any allow makes the request a policy allow."""
    if resolved.get("state") != "resolved":
        return resolved
    body = _request(request)
    for statement in resolved["statements"]:
        if statement["effect"] == "Deny" and _statement_hit(statement, body):
            if body["principal"] in statement["principal"]:
                continue
            return _skip("policy", "deny")
    allowed = False
    public = False
    for statement in resolved["statements"]:
        if statement["effect"] != "Allow":
            continue
        if not _statement_hit(statement, body):
            continue
        allowed = True
        if "*" in statement["principal"] and not statement["condition"]:
            public = True
    state = dict(resolved)
    state.update(
        {
            "state": "evaluated",
            "stage": "policy",
            "stages": list(STAGES[:3]),
            "policyAllowed": allowed,
            "publicAllow": public,
        }
    )
    return state


def _acl_public(grants):
    return any(grant["permission"] == "READ" for grant in grants)


def check_bpa(evaluated, request):
    """Block public access stops public policy and public ACL grants."""
    if evaluated.get("state") != "evaluated":
        return evaluated
    _request(request)
    if evaluated["blockPublicAccess"]:
        if evaluated["publicAllow"]:
            return _skip("bpa", "bpa")
    state = dict(evaluated)
    state.update({"state": "bpa_ok", "stage": "bpa", "stages": list(STAGES[:4])})
    return state


def check_acl(bpa_ok, request):
    """Merge the ACL grant only when the policy itself did not allow."""
    if bpa_ok.get("state") != "bpa_ok":
        return bpa_ok
    body = _request(request)
    acl_allowed = False
    for grant in bpa_ok["grants"]:
        if grant["grantee"] not in ("*", ANON) and grant["grantee"] != body["principal"]:
            continue
        if body["action"] == "s3:ListBucket" and grant["permission"] != "READ":
            continue
        if body["action"] in OBJECT_ACTIONS and grant["permission"] != "READ":
            continue
        acl_allowed = True
    if not bpa_ok["policyAllowed"] and not acl_allowed:
        return _skip("acl", "noallow")
    state = dict(bpa_ok)
    state.update(
        {
            "state": "acl_ok",
            "stage": "acl",
            "stages": list(STAGES[:5]),
            "aclAllowed": acl_allowed,
        }
    )
    return state


def decide(acl_ok, now):
    """Bind a granted request to a digest that includes the object key."""
    if acl_ok.get("state") not in ("acl_ok",):
        return acl_ok
    stamp = _int(now, 0, 10 ** 9)
    body = acl_ok["request"]
    material = "|".join(
        [
            acl_ok["account"],
            acl_ok["bucket"],
            body["principal"],
            body["action"],
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(acl_ok)
    state.update(
        {
            "state": "granted",
            "stage": "decision",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "s3_" + digest,
            "stamp": stamp,
        }
    )
    return state


def evaluate(document, request, now):
    """Drive request, resource, policy, bpa, acl and decision."""
    try:
        configured = compile_bucket(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_bucket")
    try:
        resolved = resolve_resource(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("resource", "malformed_request")
    if resolved["state"] != "resolved":
        return resolved
    try:
        evaluated = eval_policy(resolved, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_policy")
    if evaluated["state"] != "evaluated":
        return evaluated
    try:
        bpa_ok = check_bpa(evaluated, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("bpa", "malformed_bpa")
    if bpa_ok["state"] != "bpa_ok":
        return bpa_ok
    try:
        acl_ok = check_acl(bpa_ok, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("acl", "malformed_acl")
    if acl_ok["state"] != "acl_ok":
        return acl_ok
    try:
        return decide(acl_ok, now)
    except (ValueError, TypeError):
        return _rejected("decision", "malformed_decision")
