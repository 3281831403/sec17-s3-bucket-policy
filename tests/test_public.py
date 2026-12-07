"""Public acceptance tests for the S3 bucket policy review."""

from __future__ import annotations

import pytest

from bucketguard import (
    STAGES,
    check_acl,
    check_bpa,
    compile_bucket,
    decide,
    eval_policy,
    evaluate,
    profile,
    resolve_resource,
)


def stmt(effect="Allow", principal="*", action=None, resource=None, condition=None):
    return {
        "effect": effect,
        "principal": principal,
        "action": action or ["s3:GetObject"],
        "resource": resource or ["arn:aws:s3:::data-bucket/*"],
        "condition": condition or {},
    }


def doc(**over):
    raw = {
        "account": "123456789012",
        "bucket": "data-bucket",
        "region": "us-east-1",
        "blockPublicAccess": False,
        "policy": {"statements": [stmt()]},
        "acl": {"grants": []},
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "principal": "210987654321",
        "action": "s3:GetObject",
        "resource": "arn:aws:s3:::data-bucket/report.csv",
        "context": {},
    }
    raw.update(over)
    return raw


def test_profile_and_basic_object_read():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_statements"] == 4
    assert compile_bucket(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_bucket(doc(bucket="Bad Bucket"))

    state = evaluate(doc(), req(), 100)
    assert state["state"] == "granted" and state["stages"] == list(STAGES)


def test_missing_vpce_context_breaks_the_condition():
    vpce = doc(policy={"statements": [stmt(principal=["210987654321"], condition={
        "aws:SourceVpce": {"operator": "StringEquals", "values": ["vpce-123"]},
    })]})
    denied = evaluate(vpce, req(), 100)
    assert denied["state"] == "skipped" and denied["reason"] == "noallow"
    assert denied["stages"] == list(STAGES[:5])


def test_block_public_access_covers_public_acl_grants():
    public_acl = doc(blockPublicAccess=True, acl={"grants": [{"grantee": "*", "permission": "READ"}]},
                     policy={"statements": [stmt(action=["s3:ListBucket"], resource=["arn:aws:s3:::data-bucket"])]})
    state = evaluate(public_acl, req(principal="anonymous", action="s3:ListBucket",
                                     resource="arn:aws:s3:::data-bucket"), 100)
    assert state["state"] == "skipped" and state["reason"] == "bpa"
    assert state["stages"] == list(STAGES[:4])


def test_object_action_needs_an_object_key():
    state = evaluate(doc(), req(resource="arn:aws:s3:::data-bucket"), 100)
    assert state["state"] == "skipped" and state["reason"] == "form"
    assert state["stages"] == list(STAGES[:2])


def test_digest_binds_the_object_key():
    left = evaluate(doc(), req(), 100)
    right = evaluate(doc(), req(resource="arn:aws:s3:::data-bucket/other.csv"), 100)
    assert left["digest"] != right["digest"]
    assert left["handle"] == "s3_" + left["digest"] and left["stamp"] == 100
