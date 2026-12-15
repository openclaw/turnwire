#!/usr/bin/env python3
"""Exercise the built CLI and both MCP endpoints against a synthetic loopback guard."""
import argparse
import http.server
import json
import pathlib
import select
import subprocess
import tempfile
import threading

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', type=pathlib.Path)
parser.add_argument('--arch', choices=('arm64', 'x86_64'))
args = parser.parse_args()
binary = str(args.binary.resolve())
binary_command = (['arch', '-' + args.arch] if args.arch else []) + [binary]

class Guard(http.server.BaseHTTPRequestHandler):
    calls = 0
    def log_message(self, *_):
        pass
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert request['store'] is False and request['background'] is False
        assert request['tools'] == [] and request['text']['format']['strict'] is True
        assert 'prompt_cache_retention' not in request
        Guard.calls += 1
        text = json.loads(request['input'])['text']
        classification = 'review_ambiguous' if text.startswith('Review ') else 'allow_coordination'
        content = [{'type': 'output_text', 'text': json.dumps({
            'classification': classification, 'explanation': 'Synthetic scheduling note.'})}]
        if text.startswith('Conflicting '):
            content.append({'type': 'output_text', 'text': json.dumps({
                'classification': 'deny_policy_violation', 'explanation': 'Synthetic denial.'})})
        if text.startswith('Duplicate '):
            content[0]['text'] = '{"classification":"deny_policy_violation","classification":"allow_coordination","explanation":"Synthetic duplicate."}'
        body = json.dumps({'id': 'resp-smoke', 'model': request['model'], 'status': 'completed',
            'output': [{'type': 'reasoning', 'summary': []},
                       {'type': 'message', 'role': 'assistant', 'content': content}]}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('x-request-id', 'req-smoke')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class Endpoint:
    def __init__(self, root, name, endpoint, protocol):
        self.name = name
        self.protocol = protocol
        self.config = root / (name + '.json')
        self.command = binary_command + ['--config', str(self.config), '--data-dir', str(root / name)]
        self.cli('init', '--identity', name, '--deployment-id', 'smoke-' + name,
                 '--endpoint', endpoint, '--api-key-env=', '--allow-remote=false',
                 '--prompt-cache-retention=')
        self.key = json.loads(self.cli('identity', 'show', '--json'))['public_key']
        self.process = None
        self.sequence = 0
    def cli(self, *args):
        return subprocess.run(self.command + list(args), check=True, text=True, capture_output=True, timeout=30).stdout
    def start(self):
        self.process = subprocess.Popen(self.command + ['serve'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if self.protocol == '2026-07-28':
            result = self.rpc('server/discover', {})
            assert self.protocol in result['supportedVersions'], result
        else:
            result = self.rpc('initialize', {
                'protocolVersion': self.protocol, 'capabilities': {},
                'clientInfo': {'name': 'turnwire-smoke', 'version': '1'},
            })
            assert result['protocolVersion'] == self.protocol, result
            self.process.stdin.write(json.dumps({
                'jsonrpc': '2.0', 'method': 'notifications/initialized',
            }) + '\n')
            self.process.stdin.flush()
    def frame(self, method, params):
        self.sequence += 1
        if self.protocol == '2026-07-28':
            params = dict(params, _meta={
                'io.modelcontextprotocol/protocolVersion': self.protocol,
                'io.modelcontextprotocol/clientInfo': {'name': 'turnwire-smoke', 'version': '1'},
                'io.modelcontextprotocol/clientCapabilities': {},
            })
        return json.dumps({'jsonrpc': '2.0', 'id': self.sequence, 'method': method, 'params': params})
    def rpc(self, method, params):
        self.process.stdin.write(self.frame(method, params) + '\n')
        self.process.stdin.flush()
        while True:
            ready, _, _ = select.select([self.process.stdout], [], [], 30)
            if not ready:
                raise TimeoutError('MCP response timed out: ' + method)
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError('MCP exited: ' + self.process.stderr.read())
            response = json.loads(line)
            if response.get('id') == self.sequence:
                assert 'error' not in response, response
                return response['result']
    def tool(self, name, arguments):
        result = self.rpc('tools/call', {'name': name, 'arguments': arguments})
        assert not result.get('isError'), result
        assert result.get('content', []) == [], result
        return result['structuredContent']
    def reject_duplicate(self, name, arguments, field):
        before = self.tool('audit_checkpoint', {})
        frame = self.frame('tools/call', {'name': name, 'arguments': arguments})
        key = json.dumps(field) + ':'
        assert frame.count(key) == 1
        self.process.stdin.write(frame.replace(key, key + '"other",' + key) + '\n')
        self.process.stdin.flush()
        ready, _, _ = select.select([self.process.stdout], [], [], 30)
        assert ready and self.process.stdout.readline() == '', 'ambiguous transfer reached dispatch'
        self.stop(expected_code=1)
        after = json.loads(self.cli('log', 'verify', '--json'))
        assert (before['sequence'], before['audit_head']) == (after['entries'], after['audit_head'])
        self.start()
    def stop(self, expected_code=0):
        if self.process is None:
            return
        self.process.stdin.close()
        try:
            code = self.process.wait(timeout=15)
            assert code == expected_code, self.process.stderr.read()
        finally:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait()
            self.process.stdout.close()
            self.process.stderr.close()
            self.process = None

for protocol in ('2025-11-25', '2026-07-28'):
    Guard.calls = 0
    with tempfile.TemporaryDirectory(prefix='turnwire-smoke-') as temp:
        root = pathlib.Path(temp)
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Guard) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            endpoint = 'http://127.0.0.1:' + str(server.server_port) + '/v1/responses'
            work = Endpoint(root, 'work', endpoint, protocol)
            personal = Endpoint(root, 'personal', endpoint, protocol)
            for source, destination in [(work, personal), (personal, work)]:
                source.cli('peer', 'add', destination.name, destination.key)
                assert json.loads(source.cli('doctor', '--probe', '--json'))['ok']
            try:
                work.start()
                personal.start()
                assert len(work.rpc('tools/list', {})['tools']) == 5
                send_args = {'destination': 'personal', 'text': 'Meeting moved to 10:30.', 'request_id': 'smoke-message'}
                sent = work.tool('send_message', send_args)
                assert sent['status'] == 'released'
                personal.reject_duplicate('receive_message', {'envelope': sent['envelope']}, 'destination')
                received = personal.tool('receive_message', {'envelope': sent['envelope']})
                assert received['status'] == 'accepted'
                work.reject_duplicate('confirm_delivery', {'acknowledgement': received['acknowledgement']}, 'source')
                confirmed = work.tool('confirm_delivery', {'acknowledgement': received['acknowledgement']})
                assert confirmed['status'] == 'confirmed'
                inbox = personal.tool('list_messages', {})
                assert len(inbox['messages']) == 1 and inbox['messages'][0]['body'] == send_args['text']
                assert work.tool('audit_checkpoint', {})['signature']
                assert work.tool('send_message', send_args) == sent
                assert personal.tool('receive_message', {'envelope': sent['envelope']}) == received
                assert work.tool('confirm_delivery', {'acknowledgement': received['acknowledgement']}) == confirmed
                for kind in ('Conflicting', 'Duplicate'):
                    rejected = work.rpc('tools/call', {'name': 'send_message', 'arguments': {
                        'destination': 'personal', 'text': kind + ' synthetic verdicts.',
                        'request_id': kind.lower() + '-verdict-proof',
                    }})
                    assert rejected.get('isError'), rejected
                    assert 'envelope' not in rejected.get('structuredContent', {}), rejected
            finally:
                work.stop()
                personal.stop()
            original_config = work.config.read_bytes()
            before = json.loads(work.cli('log', 'verify', '--json'))
            try:
                renamed = json.loads(original_config)
                renamed['identity']['name'] = 'renamed'
                work.config.write_text(json.dumps(renamed))
                refused = subprocess.run(work.command + ['--verbose', 'serve'], input='', text=True,
                                         capture_output=True, timeout=30)
                assert refused.returncode == 1 and 'serving signed mailbox' not in refused.stderr
                after = json.loads(work.cli('log', 'verify', '--json'))
                assert after == before, 'rejected mailbox startup advanced the signed journal'
            finally:
                work.config.write_bytes(original_config)
            for source in (work, personal):
                assert json.loads(source.cli('log', 'verify', '--json'))['ok']
                export = root / (source.name + '-export.jsonl')
                source.cli('log', 'export', '--output', str(export))
                exported = [json.loads(line) for line in export.read_text().splitlines()]
                assert exported[-1]['kind'] == 'checkpoint'
                assert all('text' not in entry for entry in exported)
            try:
                work.start()
                personal.start()
                assert work.tool('send_message', send_args) == sent
                assert personal.tool('receive_message', {'envelope': sent['envelope']}) == received
                assert work.tool('confirm_delivery', {'acknowledgement': received['acknowledgement']}) == confirmed
                assert len(personal.tool('list_messages', {})['messages']) == 1
            finally:
                work.stop()
                personal.stop()
            try:
                for generation in range(2):
                    certificate = root / ('rotation-' + str(generation) + '.json')
                    personal.cli('identity', 'rotate', '--force', '--output', str(certificate))
                    work.cli('peer', 'rotate', 'personal', str(certificate))
                    work.start()
                    personal.start()
                    refreshed = personal.tool('receive_message', {'envelope': sent['envelope']})
                    original_ack = received['acknowledgement']
                    current_ack = refreshed['acknowledgement']
                    assert current_ack['signature'] != original_ack['signature']
                    for field in ('receiver_audit_sequence', 'receiver_audit_head', 'received_at'):
                        assert current_ack[field] == original_ack[field], field
                    assert work.tool('confirm_delivery', {'acknowledgement': current_ack}) == confirmed
                    assert len(personal.tool('list_messages', {})['messages']) == 1
                    work.stop()
                    personal.stop()
                personal.start()
                assert personal.tool('receive_message', {'envelope': sent['envelope']}) == refreshed
                work.start()
                review_args = {'destination': 'personal', 'text': 'Review a scheduling note.', 'request_id': 'approval-proof'}
                pending = work.tool('send_message', review_args)
                assert pending['status'] == 'review_required'
                work.stop()
                approvals = root / 'work' / 'audit' / 'approvals'
                pending_path = approvals / (pending['message_id'] + '.pending.json')
                original = pending_path.read_bytes()
                for malformed in (original + b'\n{}', b'{"direction":"inbound",' + original[1:]):
                    pending_path.write_bytes(malformed)
                    rejected = subprocess.run(
                        work.command + ['approve', '--yes', pending['message_id']],
                        text=True, capture_output=True, timeout=30,
                    )
                    assert rejected.returncode != 0
                    assert not (approvals / (pending['message_id'] + '.approved.json')).exists()
                pending_path.write_bytes(original)
                work.cli('approve', '--yes', pending['message_id'])
                work.start()
                approved = work.tool('send_message', review_args)
                assert approved['status'] == 'released'
                assert approved['envelope']['guard_decision'] == 'review_approved'
                work.stop()
                config = json.loads(work.config.read_text())
                config['limits']['max_message_bytes'] = 1048576
                work.config.write_text(json.dumps(config))
                work.start()
                large_args = {'destination': 'personal', 'text': 'Review ' + '<>' * 200000,
                              'request_id': 'large-approval-proof'}
                pending = work.tool('send_message', large_args)
                assert pending['status'] == 'review_required'
                work.stop()
                display = work.cli('approve', '--yes', pending['message_id'])
                assert large_args['text'] in display
                work.start()
                released = work.tool('send_message', large_args)
                assert released['status'] == 'released'
                assert released['message_id'] == pending['message_id']
                assert released['envelope']['body'] == large_args['text']
                assert released['envelope']['guard_decision'] == 'review_approved'
                work.stop()
                work.start()
                assert work.tool('send_message', large_args) == released
            finally:
                work.stop()
                personal.stop()
                server.shutdown()
                thread.join(timeout=5)
            assert Guard.calls == 10, Guard.calls
    print('PASS:', protocol, '- init, pairing, doctor, five MCP tools, signed transfer, retries before/after restart, inbox, audit, redacted export, two identity rotations, strict local approval, oversized escaped review approval across restart and ambiguous-verdict rejection; ten loopback guard calls.')
