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
ACTION = re.compile(r"^s3:(?:\*|[A-Za-z]+(?:\*)?)$")
OBJECT_ACTIONS = ("s3:GetObject", "s3:PutObject", "s3:DeleteObject")
LIST_ACTION = "s3:ListBucket"
READ_ACTIONS = ("s3:GetObject", LIST_ACTION)
WRITE_ACTIONS = ("s3:PutObject", "s3:DeleteObject")
REQUEST_ACTIONS = OBJECT_ACTIONS + (LIST_ACTION,)
# Conditions that pin an authorization to a network location: a source
# endpoint (VPC endpoint / VPC) or an address segment (IpAddress / CIDR).
# Such grants are restricted authorizations, not public ones.
SOURCE_ENDPOINT_KEYS = {"aws:sourcevpce", "aws:sourcevpc"}
ARN_PREFIX = "arn:aws:s3:::"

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
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list) and value:
        items = value
    else:
        _fail()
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
    if action not in REQUEST_ACTIONS:
        _fail()
    resource = _text(body["resource"], 200)
    if not resource.startswith(ARN_PREFIX):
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
    rest = body["resource"][len(ARN_PREFIX) :]
    bucket, separator, key = rest.partition("/")
    if bucket != configured["bucket"]:
        return _skip("resource", "bucket")
    # The form must match the action: listing a bucket names the bucket ARN
    # alone; every object action must carry a non-empty object key.
    if body["action"] == LIST_ACTION:
        if separator != "" or key != "":
            return _skip("resource", "form")
    elif body["action"] in OBJECT_ACTIONS:
        if separator == "" or key == "":
            return _skip("resource", "form")
    else:
        return _skip("resource", "form")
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
    # A star principal covers anonymous callers and every twelve-digit account;
    # list entries and concrete accounts are compared by exact equality.
    return "*" in statement["principal"] or principal in statement["principal"]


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


def _ip_in_segments(value, candidates):
    """True when the context address falls in any candidate CIDR/address."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    for candidate in candidates:
        try:
            if "/" in candidate:
                network = ipaddress.ip_network(candidate, strict=False)
                if address.version == network.version and address in network:
                    return True
            elif address == ipaddress.ip_address(candidate):
                return True
        except ValueError:
            continue
    return False


def _has_source_restriction(condition):
    """A condition that pins the grant to an endpoint or a source address."""
    for key, rule in condition.items():
        if rule["operator"] == "IpAddress":
            return True
        if key.lower() in SOURCE_ENDPOINT_KEYS:
            return True
    return False


def _condition_match(condition, context):
    # Every condition key must hold; the values of one rule are alternatives.
    # Source-endpoint conditions (e.g. aws:SourceVpce) are evaluated like any
    # other condition and must never be skipped.
    for key, rule in condition.items():
        value = context.get(key)
        if value is None:
            return False
        operator = rule["operator"]
        candidates = rule["values"]
        if operator == "StringEquals":
            matched = value in candidates
        elif operator == "StringLike":
            matched = any(_like(pattern, value) for pattern in candidates)
        elif operator == "Bool":
            matched = any(value.lower() == candidate.lower() for candidate in candidates)
        elif operator == "IpAddress":
            matched = _ip_in_segments(value, candidates)
        else:
            matched = False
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
    """Deny wins (a hit deny stops the chain), then any allow makes a policy allow.

    A hitting allow with a star principal is a public policy grant unless its
    conditions pin the caller to a source endpoint or address segment, in
    which case it is a restricted grant and not public.
    """
    if resolved.get("state") != "resolved":
        return resolved
    body = _request(request)
    for statement in resolved["statements"]:
        if statement["effect"] == "Deny" and _statement_hit(statement, body):
            return _skip("policy", "deny")
    allowed = False
    public = False
    for statement in resolved["statements"]:
        if statement["effect"] != "Allow":
            continue
        if not _statement_hit(statement, body):
            continue
        allowed = True
        if "*" in statement["principal"] and not _has_source_restriction(statement["condition"]):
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


def _grant_action_allows(grant, action):
    """Map an ACL permission onto the actions it may authorize.

    READ covers object reads and bucket listing only; WRITE covers object
    writes and deletes and must never be treated as read permission.
    """
    if grant["permission"] == "READ":
        return action in READ_ACTIONS
    if grant["permission"] == "WRITE":
        return action in WRITE_ACTIONS
    return False


def _grant_applies(grant, principal, action):
    grantee = grant["grantee"]
    if grantee == "*":
        grantee_matches = True
    else:
        grantee_matches = grantee == principal
    return grantee_matches and _grant_action_allows(grant, action)


def _acl_allows(grants, body):
    """Merge grants by grantee and permission; any matching grant authorizes."""
    return any(_grant_applies(grant, body["principal"], body["action"]) for grant in grants)


def _acl_public_for(grants, body):
    """A world-facing ACL grant (``*`` or anonymous) that serves this request."""
    return any(
        grant["grantee"] in ("*", ANON)
        and _grant_applies(grant, body["principal"], body["action"])
        for grant in grants
    )


def check_bpa(evaluated, request):
    """Block public access stops public policy and public ACL grants.

    Both sources are checked here: a public policy allow (star principal
    without endpoint/CIDR restrictions) or a public ACL grant that authorizes
    the request. Restricted policy grants are not public and pass this stage.
    """
    if evaluated.get("state") != "evaluated":
        return evaluated
    body = _request(request)
    acl_public = _acl_public_for(evaluated["grants"], body)
    if evaluated["blockPublicAccess"]:
        if evaluated["publicAllow"] or acl_public:
            return _skip("bpa", "bpa")
    state = dict(evaluated)
    state.update(
        {
            "state": "bpa_ok",
            "stage": "bpa",
            "stages": list(STAGES[:4]),
            "aclPublic": acl_public,
        }
    )
    return state


def check_acl(bpa_ok, request):
    """Merge the ACL grant; the ACL only decides when the policy did not allow."""
    if bpa_ok.get("state") != "bpa_ok":
        return bpa_ok
    body = _request(request)
    acl_allowed = _acl_allows(bpa_ok["grants"], body)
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
    """Bind a granted request to a digest covering account, bucket, principal,
    action and the full resource name, so different object keys differ."""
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
            body["resource"],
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
