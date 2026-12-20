# Repository instructions

## Node runtime security

Container builds use Node.js 22.23.4 or a newer security patch in the same major to address CVE-2026-111497. Keep exact patched image tags and local runtime pins aligned. Rebuild and redeploy every affected image; restarting an existing image does not update Node.

## Media proxy

Keep publicDestinationsOnly enabled in server.js. Check direct requests and
every redirect, and keep the HTTP and HTTPS agents on the same validated DNS
answers. Preserve Range headers and the host:port/path format. Use mocked
upstreams in the Node 22 test suite. Run npm run lint and npm test.

Keep the transport on http-proxy 1.18.1 or a compatible patched release. In public mode the proxy checks each redirect itself and removes authorization and cookies when the origin changes.
