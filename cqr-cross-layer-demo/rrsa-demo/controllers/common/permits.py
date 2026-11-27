"""Trusted issuer/owner HMAC permits for an exact operation.

The investigator receives only the signed envelope. Issuer and owner must keep
this key outside investigator credentials. HMAC is a reference trust profile,
not third-party nonrepudiation or a replacement for transport authentication.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import time

from agent.lifecycle import canonical, digest, require, validate_request

SCHEMA = 'telco-owner-permit-v1'
ZERO = '0' * 64


def subject_digest(request: dict) -> str:
    """Avoid a self-referential hash: only permit_sha256 is zeroed for signing."""
    subject = validate_request(request)
    subject['permit_sha256'] = ZERO
    return digest(subject)


def issue(request: dict, key: bytes, *, issuer: str, ttl_ns: int,
          now_ns: int | None = None) -> tuple[dict, dict]:
    require(isinstance(key, bytes) and len(key) >= 32, 'issuer_key_too_short')
    require(type(ttl_ns) is int and 0 < ttl_ns <= 60_000_000_000, 'invalid_permit_ttl')
    now = time.time_ns() if now_ns is None else now_ns
    claims = {'schema': SCHEMA, 'issuer': issuer, 'audience': request['owner_id'],
              'subject_sha256': subject_digest(request), 'issued_wall_ns': now,
              'expires_wall_ns': now + ttl_ns}
    token = {'claims': claims, 'mac': hmac.new(key, canonical(claims).encode(), hashlib.sha256).hexdigest()}
    bound = copy.deepcopy(request)
    bound['permit_sha256'] = digest(token)
    return validate_request(bound), token


def verify(request: dict, token: dict, key: bytes, *, issuer: str, audience: str,
           now_ns: int | None = None) -> None:
    validate_request(request)
    require(isinstance(key, bytes) and len(key) >= 32, 'owner_key_too_short')
    require(isinstance(token, dict) and set(token) == {'claims', 'mac'}, 'invalid_permit')
    c = token['claims']
    require(isinstance(c, dict) and set(c) == {'schema', 'issuer', 'audience', 'subject_sha256',
                                           'issued_wall_ns', 'expires_wall_ns'}, 'invalid_permit_claims')
    require(c['schema'] == SCHEMA and c['issuer'] == issuer and c['audience'] == audience,
            'permit_issuer_or_audience')
    expected = hmac.new(key, canonical(c).encode(), hashlib.sha256).hexdigest()
    require(isinstance(token['mac'], str) and hmac.compare_digest(expected, token['mac']), 'permit_signature')
    require(digest(token) == request['permit_sha256'] and c['subject_sha256'] == subject_digest(request),
            'permit_request_binding')
    now = time.time_ns() if now_ns is None else now_ns
    start, end = c['issued_wall_ns'], c['expires_wall_ns']
    require(type(start) is int and type(end) is int and 0 < end-start <= 60_000_000_000,
            'invalid_permit_window')
    require(start <= now < end, 'permit_not_current')
