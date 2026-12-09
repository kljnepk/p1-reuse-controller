# E1 HTTP worker variant

E1 adds bounded HTTP request reads to the R016 test workers and P1 demo transport. The original R016 service files and provenance pins remain unchanged. The worker launcher is an optional overlay under security/r016-authenticated-workers-r2/e1_http/.

The HTTP server rejects malformed or ambiguous POST framing before dispatching the service handler: it requires one decimal Content-Length, rejects Transfer-Encoding, and enforces the request byte cap. Reads have absolute and idle deadlines. Worker R014/C71 servers remain single-threaded, so E1 does not introduce concurrent SQLite access. Both E1 server classes bind numeric IPv4 loopback directly through TCPServer and do not call HTTPServer's reverse-DNS lookup.

## Checks

From the repository root:

    python3 -B -m unittest tests.test_http_deadline -v
    python3 -I -B -S reproduction/verify.py

To run the R2 integration with the explicit E1 launcher overlay, including the combined Issue 01 + R2 reconstruction:

    python3 -I -B -S security/r016-authenticated-workers-r2/verify_variants.py --e1 --variant combined --work /tmp/p1-e1-issue01-r2

To exercise both R2-only and Issue 01 + R2 reconstructions through the E1 overlay:

    python3 -I -B -S security/r016-authenticated-workers-r2/verify_variants.py --e1 --variant both --work /tmp/p1-e1-r2-both

Each work path must be new and outside the checkout. The default verify_variants.py invocation remains the original R2 gate and does not use the E1 overlay.
