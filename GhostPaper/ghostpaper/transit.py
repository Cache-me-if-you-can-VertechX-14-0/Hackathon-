# GHOST PAPER secure transit: one-time keys per transfer, signed hop chain,
# backtracking to the last trusted node, and system-wide lockdown on any breach.
#
# What this module guarantees (within the prototype trust model):
#   * Every transfer (question-paper bundle outward, sealed answers inward) is
#     encrypted under a fresh random key that is never reused. The key never
#     travels with the file; it is delivered as a one-time transfer code over a
#     separate channel (voice/SMS/courier in a real deployment).
#   * Every node that handles the file appends a signed hop record to a hash
#     chain. The receiver verifies the whole chain. If any link is broken,
#     the trace reports the LAST TRUSTED NODE and the FIRST BAD HOP.
#   * Any verification failure (tamper, wrong key, replay, expiry, unknown
#     node, misrouting) raises an incident and puts the instance into
#     LOCKDOWN: releases, unlocks, transfers and new exam sessions are refused
#     until 3 of 5 trustees sign a "pathway secured" certificate. All unused
#     transfer keys are revoked at that point, so the pathway restarts with new keys.
#
# What it cannot do: software cannot physically recall a file that has already
# left, nor identify an external attacker by itself. It proves WHERE integrity
# broke, stops everything from that point, and records evidence.

import base64
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519

from .core import b64, un64, canonical, digest, derive, encrypt, decrypt, private_bytes, public_bytes

TRANSFER_TTL = 72 * 3600           # a transfer key dies after 72 hours even if unused
CODE_BYTES = 20                    # 160-bit one-time transfer code
LOCKDOWN_CLEAR_THRESHOLD = 3       # trustees required to certify the pathway secured
CODE_STRIKES = 3                   # wrong one-time codes tolerated per transfer before lockdown


class TransitBreach(Exception):
    """Raised when a transfer fails verification. Carries the trace."""
    def __init__(self, reason, trace):
        super().__init__(reason)
        self.reason = reason
        self.trace = trace


def new_transfer_code():
    # Base32 without padding: easy to read aloud over a phone, 32 characters.
    return base64.b32encode(secrets.token_bytes(CODE_BYTES)).decode().rstrip('=')


def code_key(code, transfer_id):
    code = code.strip().replace(' ', '').replace('-', '').upper()
    try:
        raw = base64.b32decode(code + '=' * (-len(code) % 8))
    except Exception:
        raise ValueError('Transfer code is not valid base32.')
    if len(raw) != CODE_BYTES:
        raise ValueError('Transfer code has the wrong length.')
    return derive(raw, 'transit-key:' + transfer_id)


def hop_message(transfer_id, index, node, prev, stamped_at):
    return canonical({'transfer_id': transfer_id, 'hop': index, 'node': node, 'prev': prev, 'time': stamped_at})


def hop_hash(header_hash, hops):
    value = header_hash
    for hop in hops:
        value = digest({'prev': value, 'hop': {k: hop[k] for k in ('hop', 'node', 'time', 'signature')}})
    return value


def sign_hop(transfer_id, hops, header_hash, node, signing_private):
    """Append a signed hop record. prev = chain head before this hop."""
    prev = hop_hash(header_hash, hops)
    index = len(hops)
    stamped_at = time.time()
    signature = ed25519.Ed25519PrivateKey.from_private_bytes(un64(signing_private)).sign(hop_message(transfer_id, index, node, prev, stamped_at))
    hops.append({'hop': index, 'node': node, 'prev': prev, 'time': stamped_at, 'signature': b64(signature)})
    return hops


def seal_transfer(kind, exam_id, origin, destination, payload, origin_signing_private, origin_node):
    """Encrypt payload under a brand-new one-time key. Returns (envelope, code)."""
    transfer_id = secrets.token_hex(16)
    code = new_transfer_code()
    key = code_key(code, transfer_id)
    ciphertext = encrypt(key, payload, 'transit:' + transfer_id)
    now = time.time()
    header = {'transfer_id': transfer_id, 'kind': kind, 'exam_id': exam_id, 'origin': origin,
              'destination': destination, 'issued_at': now, 'expires_at': now + TRANSFER_TTL,
              'key_id': digest({'code_hash': digest(code), 'transfer_id': transfer_id}),
              'payload_hash': digest(ciphertext)}
    header_signature = b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(origin_signing_private)).sign(canonical(header)))
    header_hash = digest({'header': header, 'signature': header_signature})
    hops = sign_hop(transfer_id, [], header_hash, origin_node, origin_signing_private)
    envelope = {'format': 'ghostpaper-transit/1', 'header': header, 'header_signature': header_signature,
                'hops': hops, 'ciphertext': ciphertext}
    return envelope, code


def stamp(envelope, node, signing_private):
    """A relay adds its signed hop. Does not need, and cannot obtain, the key."""
    header_hash = digest({'header': envelope['header'], 'signature': envelope['header_signature']})
    sign_hop(envelope['header']['transfer_id'], envelope['hops'], header_hash, node, signing_private)
    return envelope


def trace_chain(envelope, known_keys):
    """Verify header + every hop. Returns a trace dict; never raises."""
    trace = {'transfer_id': None, 'origin': None, 'destination': None, 'hops': [], 'last_trusted_node': None,
             'first_bad_hop': None, 'verdict': 'unverified', 'reason': None}
    try:
        header = envelope['header']; trace['transfer_id'] = header['transfer_id']
        trace['origin'] = header['origin']; trace['destination'] = header['destination']
        origin_key = known_keys.get(header['origin'])
        if not origin_key:
            trace['verdict'] = 'failed'; trace['reason'] = f'Origin node {header["origin"]!r} is not a registered key.'; return trace
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(un64(origin_key)).verify(un64(envelope['header_signature']), canonical(header))
        except InvalidSignature:
            trace['verdict'] = 'failed'; trace['reason'] = 'Header signature invalid: header was altered or forged.'; return trace
        if digest(envelope['ciphertext']) != header['payload_hash']:
            trace['verdict'] = 'failed'; trace['reason'] = 'Payload hash mismatch: encrypted content was altered in transit.'; return trace
        if time.time() > header['expires_at']:
            trace['verdict'] = 'failed'; trace['reason'] = 'Transfer key expired before delivery.'; return trace
        header_hash = digest({'header': header, 'signature': envelope['header_signature']})
        expected_prev = header_hash
        hops = envelope.get('hops', [])
        if not hops or hops[0]['node'] != header['origin']:
            trace['verdict'] = 'failed'; trace['reason'] = 'Chain does not start at the signed origin.'; return trace
        for i, hop in enumerate(hops):
            entry = {'hop': i, 'node': hop.get('node'), 'time': hop.get('time'), 'ok': False, 'problem': None}
            key = known_keys.get(hop.get('node'))
            if hop.get('hop') != i:
                entry['problem'] = 'Hop index out of order (a hop was removed or inserted).'
            elif not key:
                entry['problem'] = 'Unregistered node handled the transfer.'
            elif hop.get('prev') != expected_prev:
                entry['problem'] = 'Chain link broken: the record before this hop was changed.'
            else:
                try:
                    ed25519.Ed25519PublicKey.from_public_bytes(un64(key)).verify(un64(hop['signature']), hop_message(header['transfer_id'], i, hop['node'], hop['prev'], hop['time']))
                    entry['ok'] = True
                except (InvalidSignature, ValueError, KeyError):
                    entry['problem'] = 'Hop signature invalid: this node record was forged.'
            trace['hops'].append(entry)
            if not entry['ok']:
                trace['first_bad_hop'] = i
                trace['verdict'] = 'failed'
                trace['reason'] = f'Hop {i} ({hop.get("node")!r}): {entry["problem"]}'
                return trace
            trace['last_trusted_node'] = hop['node']
            expected_prev = digest({'prev': expected_prev, 'hop': {k: hop[k] for k in ('hop', 'node', 'time', 'signature')}})
        trace['verdict'] = 'ok'
        return trace
    except (KeyError, TypeError, ValueError) as exc:
        trace['verdict'] = 'failed'; trace['reason'] = f'Malformed transfer envelope: {exc}'
        return trace


class TransitMixin:
    """Mixed into Store/OfflineStore. Requires: self.get/put/log/db, self.get('public')."""

    # ---------- registry of trusted nodes ----------
    def known_keys(self):
        keys = {'authority': self.get('public')['signing']}
        keys.update(self.get('relay_public', {}))
        for centre, key in self.get('centre_public_map', {}).items():
            keys[f'centre{int(centre):03d}'] = key
        return keys

    # ---------- lockdown ----------
    def lockdown(self):
        return self.get('lockdown') or {'active': False}

    def guard_open(self, action):
        state = self.lockdown()
        if state.get('active'):
            raise PermissionError(f'SYSTEM LOCKDOWN (incident {state["incident_id"]}): {action} is blocked until '
                                  f'{LOCKDOWN_CLEAR_THRESHOLD} trustees certify the pathway secured. Reason: {state["reason"]}')

    def raise_incident(self, actor, reason, trace, extra=None):
        incident_id = secrets.token_hex(6)
        state = {'active': True, 'incident_id': incident_id, 'reason': reason, 'raised_by': actor, 'time': time.time(),
                 'trace': trace, 'clearances': {}, 'extra': extra or {}}
        self.put('lockdown', state)
        incidents = self.get('incidents', [])
        incidents.append({'incident_id': incident_id, 'reason': reason, 'time': state['time'], 'trace': trace, 'status': 'open'})
        self.put('incidents', incidents)
        # Revoke every unused transfer key: the pathway restarts with fresh keys after clearance.
        revoked = 0
        with self.db() as c:
            revoked = c.execute("UPDATE transfers SET status='revoked' WHERE status='issued'").rowcount
        self.log(actor, 'TRANSIT_BREACH_LOCKDOWN', {'incident_id': incident_id, 'reason': reason,
                 'last_trusted_node': trace.get('last_trusted_node'), 'first_bad_hop': trace.get('first_bad_hop'),
                 'origin': trace.get('origin'), 'revoked_transfers': revoked})
        return state

    def certify_secure(self, trustee, vault):
        state = self.lockdown()
        if not state.get('active'):
            raise ValueError('No active lockdown.')
        statement = {'incident_id': state['incident_id'], 'exam_id': self.get('exam')['id'], 'trustee': trustee, 'statement': 'pathway secured'}
        signature = b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(vault['signing'])).sign(canonical(statement)))
        state['clearances'][trustee] = {'statement': statement, 'signature': signature, 'time': time.time()}
        self.log(trustee, 'lockdown_clearance', {'incident_id': state['incident_id'], 'count': len(state['clearances'])})
        if len(state['clearances']) >= LOCKDOWN_CLEAR_THRESHOLD:
            for name, item in state['clearances'].items():
                ed25519.Ed25519PublicKey.from_public_bytes(un64(self.get(name + '_public'))).verify(un64(item['signature']), canonical(item['statement']))
            state['active'] = False; state['cleared_at'] = time.time()
            incidents = self.get('incidents', [])
            for inc in incidents:
                if inc['incident_id'] == state['incident_id']:
                    inc['status'] = 'cleared'; inc['cleared_by'] = sorted(state['clearances']); inc['cleared_at'] = state['cleared_at']
            self.put('incidents', incidents)
            self.log('trustees', 'LOCKDOWN_CLEARED', {'incident_id': state['incident_id'], 'by': sorted(state['clearances'])})
        self.put('lockdown', state)
        return {'active': state['active'], 'clearances': len(state['clearances']), 'required': LOCKDOWN_CLEAR_THRESHOLD}

    # ---------- transfers ----------
    def record_transfer(self, envelope, code, direction):
        header = envelope['header']
        with self.db() as c:
            c.execute('INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?,?)',
                      (header['transfer_id'], header['kind'], direction, header['origin'], header['destination'],
                       header['key_id'], 'issued', header['issued_at'], None))
        self.log(header['origin'], 'transfer_issued', {'transfer_id': header['transfer_id'], 'kind': header['kind'],
                 'destination': header['destination'], 'key_id': header['key_id'][:16], 'one_time_key': True})
        return {'transfer_id': header['transfer_id'], 'code': code, 'key_id': header['key_id']}

    def transfers(self):
        with self.db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM transfers ORDER BY issued_at DESC')]

    def receive_transfer(self, actor, envelope, code, expect_kind, expect_destination):
        """Full verification at the receiving node. Any failure => incident + lockdown."""
        self.guard_open('receiving a transfer')
        if not isinstance(envelope, dict) or envelope.get('format') != 'ghostpaper-transit/1':
            trace = {'verdict': 'failed', 'reason': 'Not a GHOST PAPER transit envelope.', 'last_trusted_node': None, 'first_bad_hop': None, 'origin': None}
            self.raise_incident(actor, trace['reason'], trace)
            raise TransitBreach(trace['reason'], trace)
        trace = trace_chain(envelope, self.known_keys())
        header = envelope.get('header', {})
        if trace['verdict'] == 'ok':
            if header.get('kind') != expect_kind:
                trace['verdict'] = 'failed'; trace['reason'] = f'Wrong transfer type: expected {expect_kind}, got {header.get("kind")}.'
            elif header.get('destination') != expect_destination:
                trace['verdict'] = 'failed'; trace['reason'] = f'Misrouted: addressed to {header.get("destination")}, received at {expect_destination}.'
            elif header.get('exam_id') != self.get('exam')['id'] if self.get('exam') else False:
                trace['verdict'] = 'failed'; trace['reason'] = 'Transfer belongs to a different exam.'
            elif header['transfer_id'] in self.get('consumed_transfers', []):
                trace['verdict'] = 'failed'; trace['reason'] = 'Replay: this one-time transfer was already delivered.'
        if trace['verdict'] == 'ok':
            try:
                payload = decrypt(code_key(code, header['transfer_id']), envelope['ciphertext'], 'transit:' + header['transfer_id'])
            except (InvalidTag, ValueError) as exc:
                # Chain and payload hash already verified, so this is a key mismatch, not tampering.
                # Allow a few honest typos; repeated failures look like guessing and trigger lockdown.
                strikes = self.get('code_strikes', {}); n = strikes.get(header['transfer_id'], 0) + 1
                strikes[header['transfer_id']] = n; self.put('code_strikes', strikes)
                self.log(actor, 'transfer_code_rejected', {'transfer_id': header['transfer_id'], 'attempt': n, 'limit': CODE_STRIKES})
                if n < CODE_STRIKES:
                    raise ValueError(f'One-time transfer code rejected (attempt {n} of {CODE_STRIKES}). Chain is intact; re-check the code with the sender. Further failures will lock the system down.')
                trace['verdict'] = 'failed'
                trace['reason'] = f'{CODE_STRIKES} wrong one-time codes for this transfer: possible key-guessing. Lockdown engaged.'
        if trace['verdict'] != 'ok':
            self.raise_incident(actor, trace['reason'], trace, {'transfer_id': header.get('transfer_id')})
            raise TransitBreach(trace['reason'], trace)
        consumed = self.get('consumed_transfers', []); consumed.append(header['transfer_id']); self.put('consumed_transfers', consumed)
        with self.db() as c:
            if c.execute('SELECT 1 FROM transfers WHERE transfer_id=?', (header['transfer_id'],)).fetchone():
                c.execute("UPDATE transfers SET status='delivered', delivered_at=? WHERE transfer_id=?", (time.time(), header['transfer_id']))
            else:
                c.execute('INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?,?)', (header['transfer_id'], header['kind'], 'inbound', header['origin'],
                          header['destination'], header['key_id'], 'delivered', header['issued_at'], time.time()))
        self.log(actor, 'transfer_received', {'transfer_id': header['transfer_id'], 'kind': header['kind'], 'hops': len(envelope['hops']),
                 'path': [h['node'] for h in envelope['hops']]})
        return payload, trace

    def acknowledge(self, transfer_id, node, signing_private):
        """Receiver signs a delivery receipt that travels back to the origin (for the origin's ledger)."""
        statement = {'transfer_id': transfer_id, 'node': node, 'delivered_at': time.time(), 'exam_id': self.get('exam')['id']}
        return {'receipt': statement, 'signature': b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(signing_private)).sign(canonical(statement)))}

    def confirm_receipt(self, ack):
        statement = ack['receipt']
        key = self.known_keys().get(statement['node'])
        if not key: raise ValueError('Receipt from an unregistered node.')
        ed25519.Ed25519PublicKey.from_public_bytes(un64(key)).verify(un64(ack['signature']), canonical(statement))
        with self.db() as c:
            row = c.execute('SELECT status,destination FROM transfers WHERE transfer_id=?', (statement['transfer_id'],)).fetchone()
            if not row: raise ValueError('Unknown transfer.')
            if row['destination'] != statement['node']: raise ValueError('Receipt signed by a node other than the destination.')
            c.execute("UPDATE transfers SET status='acknowledged', delivered_at=? WHERE transfer_id=?", (statement['delivered_at'], statement['transfer_id']))
        self.log(statement['node'], 'transfer_acknowledged', {'transfer_id': statement['transfer_id']})
        return {'acknowledged': statement['transfer_id']}

    def inspect_transfer(self, actor, envelope):
        """Read-only check by an inspector (no key needed). A failed inspection still triggers lockdown."""
        trace = trace_chain(envelope, self.known_keys()) if isinstance(envelope, dict) else {'verdict': 'failed', 'reason': 'Not an object.', 'last_trusted_node': None, 'first_bad_hop': None, 'origin': None}
        if trace['verdict'] != 'ok':
            if not self.lockdown().get('active'):
                self.raise_incident(actor, trace['reason'], trace, {'transfer_id': trace.get('transfer_id')})
        else:
            self.log(actor, 'transfer_inspected_ok', {'transfer_id': trace['transfer_id'], 'hops': len(trace['hops'])})
        return trace

    def import_incident(self, report):
        """A remote (offline) node's signed incident report propagates lockdown to the central authority."""
        statement = report['incident']; node = statement['node']
        key = self.known_keys().get(node)
        if not key: raise ValueError('Incident report from an unregistered node.')
        ed25519.Ed25519PublicKey.from_public_bytes(un64(key)).verify(un64(report['signature']), canonical(statement))
        if self.lockdown().get('active'):
            return {'already_locked': True, 'incident_id': self.lockdown()['incident_id']}
        state = self.raise_incident(node, f'Remote node {node} reported: {statement["reason"]}', statement['trace'], {'remote_incident': statement['incident_id']})
        return {'incident_id': state['incident_id'], 'propagated_from': node}

    def export_incident(self, node, signing_private):
        state = self.lockdown()
        if not state.get('active'): raise ValueError('No active incident to export.')
        statement = {'incident_id': state['incident_id'], 'node': node, 'reason': state['reason'], 'trace': state['trace'], 'time': state['time']}
        return {'incident': statement, 'signature': b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(signing_private)).sign(canonical(statement)))}
