#!/usr/bin/env python3
"""Sign an already assembled ECS payload using the official EVS client."""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

parser = argparse.ArgumentParser()
parser.add_argument('payload', type=Path)
parser.add_argument('--upload-slot-file', type=Path)
args = parser.parse_args()
os.umask(0o077)

from castlabs_evs.vmp import VMP


class SigningClient(VMP):
    def _request_single_upload(self, gz=False, account_name=None, passwd=None):
        slot_file = args.upload_slot_file
        if gz and slot_file and slot_file.exists():
            slot = json.loads(slot_file.read_text())
            url = urlsplit(slot['url'])
            if url.scheme != 'https' or url.hostname != 'evs-prod-base.s3.amazonaws.com':
                raise ValueError('Unexpected EVS upload host')
            query = parse_qs(url.query)
            if 'X-Amz-Date' in query:
                issued = datetime.strptime(query['X-Amz-Date'][0], '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
                expires = issued.timestamp() + int(query['X-Amz-Expires'][0])
            else:
                expires = int(query.get('Expires', ['0'])[0])
            slot_file.unlink()
            if expires > datetime.now(timezone.utc).timestamp() + 120:
                return slot['key'], slot['url'], slot['accel']
        return super()._request_single_upload(gz, account_name, passwd)

    def _log(self, message, end='\n'):
        if 'Acquired upload slot:' in message:
            message = ' - Official EVS upload slot acquired'
        super()._log(message, end=end)


client = SigningClient(no_ask=True, multipart_threshold=1024, connect_timeout=15,
                       upload_timeout=180, sign_timeout=60)
try:
    client.sign_pkg(str(args.payload), name_hint='Titanyung Task', gz=True)
    client.verify_pkg(str(args.payload), name_hint='Titanyung Task')
except Exception as error:
    # A transport exception can contain a pre-signed URL; keep it out of output.
    chain = []
    cause = error
    while cause is not None:
        chain.append(type(cause).__name__)
        cause = cause.__cause__
    print(json.dumps({'signing': 'failed', 'error_types': chain}))
    raise SystemExit(1)
print(json.dumps({'signing': 'verified', 'payload': str(args.payload)}))
