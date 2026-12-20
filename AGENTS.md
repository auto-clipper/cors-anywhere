# Repository instructions

## Node runtime security

Container builds use Node.js 22.23.4 or a newer security patch in the same major to address CVE-2026-111497. Keep exact patched image tags and local runtime pins aligned. Rebuild and redeploy every affected image; restarting an existing image does not update Node.

## Media proxy

Keep publicDestinationsOnly enabled in server.js. Check direct requests and
every redirect, and keep the HTTP and HTTPS agents on the same validated DNS
answers. Preserve Range headers and the host:port/path format. Use mocked
upstreams in the Node 22 test suite. Run npm run lint and npm test.
